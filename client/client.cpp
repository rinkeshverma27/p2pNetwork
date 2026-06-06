#include <iostream>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <mutex>
#include <thread>
#include <fstream>
#include <sstream>
#include <cstring>
#include <ctime>
#include <cstdlib>
#include <cstdint>
#include <algorithm>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <libgen.h>
#include "security.h"

// Structures
struct DownloadState {
    std::string group_id;
    std::string file_name;
    std::string status; // "C" for completed, "D" for downloading, "F" for failed
};

// Global Client State
std::mutex client_mutex;
std::string my_ip;
uint16_t my_port = 0;
std::string my_seeder_addr; // formatted as "IP:Port"
std::string session_token = "";
std::string current_user = "";

// Tracker address info
std::vector<std::pair<std::string, uint16_t>> trackers;

// Local files shared / seeding
std::map<std::string, std::string> shared_files; // file_name -> absolute_path
std::map<std::string, std::vector<bool>> completed_pieces; // file_name -> piece_mask

// Download history for "show downloads"
std::vector<DownloadState> download_history;

// Helpers
std::vector<std::string> split(const std::string& str, char delim) {
    std::vector<std::string> tokens;
    std::string token;
    std::istringstream tokenStream(str);
    while (std::getline(tokenStream, token, delim)) {
        tokens.push_back(token);
    }
    return tokens;
}

// Socket communication helpers
std::string read_line(int socket_fd) {
    std::string line;
    char c;
    while (true) {
        ssize_t n = recv(socket_fd, &c, 1, 0);
        if (n <= 0) break;
        if (c == '\n') break;
        line += c;
    }
    return line;
}

bool send_all(int socket_fd, const std::string& msg) {
    size_t total = 0;
    size_t bytes_left = msg.length();
    while (total < msg.length()) {
        ssize_t n = send(socket_fd, msg.c_str() + total, bytes_left, 0);
        if (n <= 0) return false;
        total += n;
        bytes_left -= n;
    }
    return true;
}

bool read_exactly(int fd, uint8_t* buffer, size_t length) {
    size_t total = 0;
    while (total < length) {
        ssize_t n = recv(fd, buffer + total, length - total, 0);
        if (n <= 0) return false;
        total += n;
    }
    return true;
}

// Resilient Tracker command sender
std::string send_tracker_cmd(const std::string& cmd) {
    for (auto const& t : trackers) {
        int tracker_fd = socket(AF_INET, SOCK_STREAM, 0);
        if (tracker_fd < 0) continue;

        // Set 2 seconds timeout to fail fast if tracker is offline
        struct timeval timeout;
        timeout.tv_sec = 2;
        timeout.tv_usec = 0;
        setsockopt(tracker_fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
        setsockopt(tracker_fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

        struct sockaddr_in serv_addr;
        memset(&serv_addr, 0, sizeof(serv_addr));
        serv_addr.sin_family = AF_INET;
        serv_addr.sin_port = htons(t.second);
        if (inet_pton(AF_INET, t.first.c_str(), &serv_addr.sin_addr) <= 0) {
            close(tracker_fd);
            continue;
        }

        if (connect(tracker_fd, (struct sockaddr*)&serv_addr, sizeof(serv_addr)) < 0) {
            close(tracker_fd);
            continue; // try next tracker
        }

        if (!send_all(tracker_fd, cmd + "\n")) {
            close(tracker_fd);
            continue;
        }

        std::string response = read_line(tracker_fd);
        close(tracker_fd);
        return response;
    }
    return "ERROR|Both trackers are offline";
}

// Calculate chunk pieces and hashes for a file without loading entire file in memory
bool calculate_file_hashes(const std::string& filepath, size_t& file_size_out, std::string& overall_hash_out, std::vector<std::string>& piece_hashes_out) {
    std::ifstream in(filepath, std::ios::binary);
    if (!in) return false;

    in.seekg(0, std::ios::end);
    file_size_out = in.tellg();
    in.seekg(0, std::ios::beg);

    const size_t chunk_size = 512 * 1024; // 512 KB
    std::vector<uint8_t> buffer(chunk_size);
    std::string concat_piece_hashes = "";

    size_t remaining = file_size_out;
    while (remaining > 0) {
        size_t to_read = std::min(chunk_size, remaining);
        in.read((char*)buffer.data(), to_read);
        if (!in) return false;

        uint8_t p_hash[20];
        sha1(buffer.data(), to_read, p_hash);
        std::string p_hash_hex = bytes_to_hex(p_hash, 20);
        piece_hashes_out.push_back(p_hash_hex);
        concat_piece_hashes += p_hash_hex;

        remaining -= to_read;
    }
    in.close();

    // Overall hash is SHA1 of concatenated piece hashes
    uint8_t o_hash[20];
    sha1((const uint8_t*)concat_piece_hashes.c_str(), concat_piece_hashes.length(), o_hash);
    overall_hash_out = bytes_to_hex(o_hash, 20);

    return true;
}

// ----------------------------------------------------
// Client Seeder Server (Client-to-Client transfers)
// ----------------------------------------------------
void handle_peer_client(int peer_fd) {
    std::string req = read_line(peer_fd);
    if (req.empty()) {
        close(peer_fd);
        return;
    }

    auto parts = split(req, '|');
    if (parts.empty()) {
        close(peer_fd);
        return;
    }

    std::string cmd = parts[0];
    if (cmd == "GET_PIECE_MASK" && parts.size() >= 2) {
        std::string file_name = parts[1];
        std::lock_guard<std::mutex> lock(client_mutex);
        if (completed_pieces.find(file_name) != completed_pieces.end()) {
            std::string mask = "";
            for (bool val : completed_pieces[file_name]) {
                mask += val ? "1" : "0";
            }
            send_all(peer_fd, "SUCCESS|" + mask + "\n");
        } else {
            send_all(peer_fd, "ERROR|File not shared or piece info unavailable\n");
        }
    }
    else if (cmd == "GET_PIECE" && parts.size() >= 3) {
        std::string file_name = parts[1];
        size_t piece_idx = std::stoull(parts[2]);
        
        std::string filepath = "";
        bool has_piece = false;
        {
            std::lock_guard<std::mutex> lock(client_mutex);
            if (shared_files.find(file_name) != shared_files.end() &&
                completed_pieces.find(file_name) != completed_pieces.end() &&
                piece_idx < completed_pieces[file_name].size() &&
                completed_pieces[file_name][piece_idx]) {
                filepath = shared_files[file_name];
                has_piece = true;
            }
        }

        if (has_piece) {
            std::ifstream in(filepath, std::ios::binary);
            if (in) {
                // Seek to offset
                size_t offset = piece_idx * 512 * 1024;
                in.seekg(0, std::ios::end);
                size_t file_size = in.tellg();

                if (offset < file_size) {
                    size_t to_read = std::min((size_t)(512 * 1024), file_size - offset);
                    std::vector<uint8_t> buffer(to_read);
                    in.seekg(offset, std::ios::beg);
                    in.read((char*)buffer.data(), to_read);
                    in.close();

                    // Send Header
                    std::string header = "OK|" + std::to_string(to_read) + "\n";
                    if (send_all(peer_fd, header)) {
                        send(peer_fd, buffer.data(), to_read, 0);
                    }
                } else {
                    send_all(peer_fd, "ERR|Offset out of range\n");
                }
            } else {
                send_all(peer_fd, "ERR|Cannot open file\n");
            }
        } else {
            send_all(peer_fd, "ERR|Piece not available\n");
        }
    }
    close(peer_fd);
}

void seeder_server_thread() {
    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) {
        std::cerr << "Error creating seeder socket" << std::endl;
        return;
    }

    int opt = 1;
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in serv_addr;
    memset(&serv_addr, 0, sizeof(serv_addr));
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(my_port);
    if (inet_pton(AF_INET, my_ip.c_str(), &serv_addr.sin_addr) <= 0) {
        std::cerr << "Invalid client IP address for seeder" << std::endl;
        close(server_fd);
        return;
    }

    if (bind(server_fd, (struct sockaddr*)&serv_addr, sizeof(serv_addr)) < 0) {
        std::cerr << "Error binding client seeder to port " << my_port << std::endl;
        close(server_fd);
        return;
    }

    if (listen(server_fd, 20) < 0) {
        std::cerr << "Error listening on client seeder" << std::endl;
        close(server_fd);
        return;
    }

    while (true) {
        struct sockaddr_in peer_addr;
        socklen_t peer_len = sizeof(peer_addr);
        int peer_fd = accept(server_fd, (struct sockaddr*)&peer_addr, &peer_len);
        if (peer_fd < 0) continue;
        std::thread(handle_peer_client, peer_fd).detach();
    }
}

// ----------------------------------------------------
// Parallel Downloading Worker Mechanics
// ----------------------------------------------------
std::mutex file_write_mutex;
std::mutex dl_state_mutex;

struct PeerPieceInfo {
    std::string ip;
    uint16_t port;
    std::vector<bool> piece_mask;
};

// Thread-safe writing of downloaded pieces
void write_piece_to_file(const std::string& path, size_t offset, const uint8_t* data, size_t size) {
    std::lock_guard<std::mutex> lock(file_write_mutex);
    std::fstream out(path, std::ios::in | std::ios::out | std::ios::binary);
    if (out) {
        out.seekp(offset);
        out.write((const char*)data, size);
        out.close();
    }
}

void download_worker(const std::string& file_name, const std::string& destination_path,
                     const std::vector<std::string>& expected_piece_hashes,
                     const std::vector<PeerPieceInfo>& active_peers,
                     std::vector<int>& pending_pieces, std::mutex& pending_mutex,
                     bool& dl_failed) {
    while (true) {
        int piece_idx = -1;
        {
            std::lock_guard<std::mutex> lock(pending_mutex);
            if (pending_pieces.empty() || dl_failed) {
                break;
            }
            piece_idx = pending_pieces.back();
            pending_pieces.pop_back();
        }

        // Find which peers possess this piece
        std::vector<const PeerPieceInfo*> eligible_peers;
        for (auto const& peer : active_peers) {
            if (piece_idx < (int)peer.piece_mask.size() && peer.piece_mask[piece_idx]) {
                eligible_peers.push_back(&peer);
            }
        }

        if (eligible_peers.empty()) {
            // No online peer currently has this piece!
            std::lock_guard<std::mutex> lock(pending_mutex);
            pending_pieces.push_back(piece_idx);
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
            continue;
        }

        // Randomly select one eligible peer to balance loads
        const PeerPieceInfo* target_peer = eligible_peers[std::rand() % eligible_peers.size()];

        // Connect to target peer and download piece
        int peer_fd = socket(AF_INET, SOCK_STREAM, 0);
        if (peer_fd < 0) {
            std::lock_guard<std::mutex> lock(pending_mutex);
            pending_pieces.push_back(piece_idx);
            continue;
        }

        struct timeval timeout;
        timeout.tv_sec = 3;
        timeout.tv_usec = 0;
        setsockopt(peer_fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
        setsockopt(peer_fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

        struct sockaddr_in peer_addr;
        memset(&peer_addr, 0, sizeof(peer_addr));
        peer_addr.sin_family = AF_INET;
        peer_addr.sin_port = htons(target_peer->port);
        if (inet_pton(AF_INET, target_peer->ip.c_str(), &peer_addr.sin_addr) <= 0) {
            close(peer_fd);
            std::lock_guard<std::mutex> lock(pending_mutex);
            pending_pieces.push_back(piece_idx);
            continue;
        }

        if (connect(peer_fd, (struct sockaddr*)&peer_addr, sizeof(peer_addr)) < 0) {
            close(peer_fd);
            std::lock_guard<std::mutex> lock(pending_mutex);
            pending_pieces.push_back(piece_idx);
            continue;
        }

        // Request piece
        std::string req = "GET_PIECE|" + file_name + "|" + std::to_string(piece_idx) + "\n";
        if (!send_all(peer_fd, req)) {
            close(peer_fd);
            std::lock_guard<std::mutex> lock(pending_mutex);
            pending_pieces.push_back(piece_idx);
            continue;
        }

        // Read piece header
        std::string header = read_line(peer_fd);
        auto hdr_parts = split(header, '|');
        if (hdr_parts.size() >= 2 && hdr_parts[0] == "OK") {
            size_t block_size = std::stoull(hdr_parts[1]);
            std::vector<uint8_t> block_buffer(block_size);

            if (read_exactly(peer_fd, block_buffer.data(), block_size)) {
                // Verify piece SHA1 hash
                uint8_t hash_res[20];
                sha1(block_buffer.data(), block_size, hash_res);
                std::string hash_hex = bytes_to_hex(hash_res, 20);

                if (hash_hex == expected_piece_hashes[piece_idx]) {
                    // Hash verified successfully! Save piece to file
                    write_piece_to_file(destination_path, piece_idx * 512 * 1024, block_buffer.data(), block_size);
                    
                    std::lock_guard<std::mutex> lock(client_mutex);
                    completed_pieces[file_name][piece_idx] = true;
                } else {
                    // Verification failed! Recycle piece to download from other peer
                    std::lock_guard<std::mutex> lock(pending_mutex);
                    pending_pieces.push_back(piece_idx);
                }
            } else {
                std::lock_guard<std::mutex> lock(pending_mutex);
                pending_pieces.push_back(piece_idx);
            }
        } else {
            std::lock_guard<std::mutex> lock(pending_mutex);
            pending_pieces.push_back(piece_idx);
        }
        close(peer_fd);
    }
}

// Background thread driving the full download session
void start_file_download_session(std::string group_id, std::string file_name, std::string destination_path,
                                 size_t file_size, std::string overall_hash,
                                 std::vector<std::string> expected_piece_hashes,
                                 std::vector<std::string> seeders_list, size_t history_idx) {
    
    size_t num_pieces = expected_piece_hashes.size();

    // Query active seeders for their piece lists
    std::vector<PeerPieceInfo> active_peers;
    for (auto const& seeder : seeders_list) {
        if (seeder == my_seeder_addr) continue; // skip ourselves
        auto parts = split(seeder, ':');
        if (parts.size() < 2) continue;

        std::string s_ip = parts[0];
        uint16_t s_port = std::stoi(parts[1]);

        int p_fd = socket(AF_INET, SOCK_STREAM, 0);
        if (p_fd >= 0) {
            struct timeval timeout;
            timeout.tv_sec = 2;
            timeout.tv_usec = 0;
            setsockopt(p_fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
            setsockopt(p_fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

            struct sockaddr_in p_addr;
            memset(&p_addr, 0, sizeof(p_addr));
            p_addr.sin_family = AF_INET;
            p_addr.sin_port = htons(s_port);
            if (inet_pton(AF_INET, s_ip.c_str(), &p_addr.sin_addr) > 0) {
                if (connect(p_fd, (struct sockaddr*)&p_addr, sizeof(p_addr)) >= 0) {
                    std::string req = "GET_PIECE_MASK|" + file_name + "\n";
                    if (send_all(p_fd, req)) {
                        std::string res = read_line(p_fd);
                        auto res_parts = split(res, '|');
                        if (res_parts.size() >= 2 && res_parts[0] == "SUCCESS") {
                            std::string mask = res_parts[1];
                            PeerPieceInfo p_info;
                            p_info.ip = s_ip;
                            p_info.port = s_port;
                            p_info.piece_mask.resize(mask.length(), false);
                            for (size_t i = 0; i < mask.length(); i++) {
                                p_info.piece_mask[i] = (mask[i] == '1');
                            }
                            active_peers.push_back(p_info);
                        }
                    }
                }
            }
            close(p_fd);
        }
    }

    if (active_peers.empty()) {
        std::cout << "\nError: All seeders for " << file_name << " are offline or unreachable!" << std::endl;
        std::lock_guard<std::mutex> lock(dl_state_mutex);
        download_history[history_idx].status = "F";
        return;
    }

    // Prepare pending pieces list
    std::vector<int> pending_pieces;
    for (int i = 0; i < (int)num_pieces; i++) {
        pending_pieces.push_back(i);
    }

    // Set up local piece state
    {
        std::lock_guard<std::mutex> lock(client_mutex);
        completed_pieces[file_name] = std::vector<bool>(num_pieces, false);
        shared_files[file_name] = destination_path;
    }

    // Spawn 5 concurrent downloading workers
    std::mutex pending_mutex;
    bool dl_failed = false;
    std::vector<std::thread> workers;
    int num_workers = std::min((size_t)5, num_pieces);
    for (int i = 0; i < num_workers; i++) {
        workers.push_back(std::thread(download_worker, file_name, destination_path,
                                      std::ref(expected_piece_hashes), std::ref(active_peers),
                                      std::ref(pending_pieces), std::ref(pending_mutex), std::ref(dl_failed)));
    }

    for (auto& w : workers) {
        w.join();
    }

    // Verify overall download completion
    bool fully_completed = true;
    {
        std::lock_guard<std::mutex> lock(client_mutex);
        for (bool val : completed_pieces[file_name]) {
            if (!val) {
                fully_completed = false;
                break;
            }
        }
    }

    if (fully_completed) {
        // Compute overall downloaded file hash
        size_t d_size;
        std::string d_hash;
        std::vector<std::string> d_pieces;
        if (calculate_file_hashes(destination_path, d_size, d_hash, d_pieces) && d_hash == overall_hash) {
            std::lock_guard<std::mutex> lock(dl_state_mutex);
            download_history[history_idx].status = "C";

            // Print requirement [C] [group id] filename indicating completed download
            std::cout << "\n[C] [" << group_id << "] " << file_name << " - Download Completed successfully!" << std::endl;

            // Automatically register as a seeder of this file with tracker
            std::string piece_hashes_concat = "";
            for (auto const& ph : expected_piece_hashes) piece_hashes_concat += ph;
            
            std::string upload_cmd = "UPLOAD_FILE|" + session_token + "|" + group_id + "|" + file_name + "|" +
                                     std::to_string(file_size) + "|" + overall_hash + "|" + piece_hashes_concat + "|" + my_seeder_addr;
            send_tracker_cmd(upload_cmd);
        } else {
            std::cout << "\nError: Integrity check failed for " << file_name << ". Redownloading suggested." << std::endl;
            std::lock_guard<std::mutex> lock(dl_state_mutex);
            download_history[history_idx].status = "F";
        }
    } else {
        std::cout << "\nError: Download incomplete for " << file_name << std::endl;
        std::lock_guard<std::mutex> lock(dl_state_mutex);
        download_history[history_idx].status = "F";
    }
}

int main(int argc, char* argv[]) {
    if (argc < 3) {
        std::cerr << "Usage: ./client <IP>:<PORT> tracker_info.txt" << std::endl;
        return 1;
    }

    // Seed CSPRNG or standard random for piece/peer picking
    std::srand(std::time(nullptr));

    std::string client_addr = argv[1];
    std::string tracker_file = argv[2];

    // Extract client IP and Port
    auto client_parts = split(client_addr, ':');
    if (client_parts.size() < 2) {
        std::cerr << "Error: Client address must be formatted as IP:PORT" << std::endl;
        return 1;
    }
    my_ip = client_parts[0];
    my_port = std::stoi(client_parts[1]);
    my_seeder_addr = my_ip + ":" + std::to_string(my_port);

    // Parse tracker_info.txt
    std::ifstream t_file(tracker_file);
    if (!t_file) {
        std::cerr << "Error opening tracker info file: " << tracker_file << std::endl;
        return 1;
    }
    std::string line;
    while (std::getline(t_file, line)) {
        if (line.empty()) continue;
        auto parts = split(line, ':');
        if (parts.size() >= 2) {
            trackers.push_back({parts[0], (uint16_t)std::stoi(parts[1])});
        }
    }
    t_file.close();

    if (trackers.empty()) {
        std::cerr << "Error: No tracker addresses found in tracker_info.txt" << std::endl;
        return 1;
    }

    // Start local Seeder Listener thread
    std::thread seeder_listener(seeder_server_thread);
    seeder_listener.detach();

    std::cout << "Client started listening on seeder port " << my_port << std::endl;
    std::cout << "Ready for commands." << std::endl;

    // Command read loop
    while (true) {
        std::cout << "client> " << std::flush;
        std::string input;
        if (!std::getline(std::cin, input)) break;
        if (input.empty()) continue;

        auto raw_parts = split(input, ' ');
        std::vector<std::string> args;
        for (auto const& p : raw_parts) {
            if (!p.empty()) args.push_back(p);
        }
        if (args.empty()) continue;

        // Command normalization logic to support both space-separated and underscore-separated formats
        std::string cmd = args[0];
        size_t skip = 1;
        if (cmd == "create" && args.size() > 1 && args[1] == "user") { cmd = "create_user"; skip = 2; }
        else if (cmd == "create" && args.size() > 1 && args[1] == "group") { cmd = "create_group"; skip = 2; }
        else if (cmd == "join" && args.size() > 1 && args[1] == "group") { cmd = "join_group"; skip = 2; }
        else if (cmd == "leave" && args.size() > 1 && args[1] == "group") { cmd = "leave_group"; skip = 2; }
        else if (cmd == "list" && args.size() > 1 && args[1] == "groups") { cmd = "list_groups"; skip = 2; }
        else if (cmd == "list" && args.size() > 1 && args[1] == "requests") { cmd = "list_requests"; skip = 2; }
        else if (cmd == "accept" && args.size() > 1 && args[1] == "request") { cmd = "accept_request"; skip = 2; }
        else if (cmd == "upload" && args.size() > 1 && args[1] == "file") { cmd = "upload_file"; skip = 2; }
        else if (cmd == "list" && args.size() > 1 && args[1] == "files") { cmd = "list_files"; skip = 2; }
        else if (cmd == "download" && args.size() > 1 && args[1] == "file") { cmd = "download_file"; skip = 2; }
        else if (cmd == "show" && args.size() > 1 && args[1] == "downloads") { cmd = "show_downloads"; skip = 2; }
        else if (cmd == "stop" && args.size() > 1 && args[1] == "share") { cmd = "stop_share"; skip = 2; }

        std::vector<std::string> cmd_args(args.begin() + skip, args.end());

        if (cmd == "quit" || cmd == "exit") {
            // Stop sharing everything upon quitting
            std::cout << "Exiting client..." << std::endl;
            break;
        }

        // Process normalized commands
        if (cmd == "create_user") {
            if (cmd_args.size() < 2) {
                std::cout << "Usage: create_user <user_id> <password>" << std::endl;
                continue;
            }
            std::string user = cmd_args[0];
            std::string pass = cmd_args[1];
            std::string tracker_cmd = "CREATE_USER|" + user + "|" + pass;
            std::string response = send_tracker_cmd(tracker_cmd);
            auto res_parts = split(response, '|');
            if (res_parts[0] == "SUCCESS") {
                std::cout << "Registration successful!" << std::endl;
            } else {
                std::cout << "Error: " << ((res_parts.size() > 1) ? res_parts[1] : "Unknown error") << std::endl;
            }
        }
        else if (cmd == "login") {
            if (cmd_args.size() < 2) {
                std::cout << "Usage: login <user_id> <password>" << std::endl;
                continue;
            }
            if (!session_token.empty()) {
                std::cout << "You are already logged in as " << current_user << ". Please logout first." << std::endl;
                continue;
            }
            std::string user = cmd_args[0];
            std::string pass = cmd_args[1];
            std::string tracker_cmd = "LOGIN|" + user + "|" + pass;
            std::string response = send_tracker_cmd(tracker_cmd);
            auto res_parts = split(response, '|');
            if (res_parts[0] == "SUCCESS" && res_parts.size() >= 2) {
                session_token = res_parts[1];
                current_user = user;
                std::cout << "Login successful! Session started." << std::endl;
            } else {
                std::cout << "Error: " << ((res_parts.size() > 1) ? res_parts[1] : "Incorrect credentials or tracker offline") << std::endl;
            }
        }
        else if (cmd == "create_group") {
            if (cmd_args.size() < 1) {
                std::cout << "Usage: create_group <group_id>" << std::endl;
                continue;
            }
            std::string gid = cmd_args[0];
            std::string tracker_cmd = "CREATE_GROUP|" + session_token + "|" + gid;
            std::string response = send_tracker_cmd(tracker_cmd);
            auto res_parts = split(response, '|');
            std::cout << ((res_parts[0] == "SUCCESS") ? "Group created successfully." : ("Error: " + ((res_parts.size() > 1) ? res_parts[1] : ""))) << std::endl;
        }
        else if (cmd == "join_group") {
            if (cmd_args.size() < 1) {
                std::cout << "Usage: join_group <group_id>" << std::endl;
                continue;
            }
            std::string gid = cmd_args[0];
            std::string tracker_cmd = "JOIN_GROUP|" + session_token + "|" + gid;
            std::string response = send_tracker_cmd(tracker_cmd);
            auto res_parts = split(response, '|');
            std::cout << ((res_parts[0] == "SUCCESS") ? "Request submitted successfully." : ("Error: " + ((res_parts.size() > 1) ? res_parts[1] : ""))) << std::endl;
        }
        else if (cmd == "leave_group") {
            if (cmd_args.size() < 1) {
                std::cout << "Usage: leave_group <group_id>" << std::endl;
                continue;
            }
            std::string gid = cmd_args[0];
            std::string tracker_cmd = "LEAVE_GROUP|" + session_token + "|" + gid;
            std::string response = send_tracker_cmd(tracker_cmd);
            auto res_parts = split(response, '|');
            std::cout << ((res_parts[0] == "SUCCESS") ? "Left group successfully." : ("Error: " + ((res_parts.size() > 1) ? res_parts[1] : ""))) << std::endl;
        }
        else if (cmd == "list_groups") {
            std::string tracker_cmd = "LIST_GROUPS|" + session_token;
            std::string response = send_tracker_cmd(tracker_cmd);
            auto res_parts = split(response, '|');
            if (res_parts[0] == "SUCCESS") {
                if (res_parts.size() > 1 && !res_parts[1].empty()) {
                    auto grps = split(res_parts[1], ',');
                    std::cout << "Available Groups:" << std::endl;
                    for (auto const& g : grps) {
                        if (!g.empty()) std::cout << " - " << g << std::endl;
                    }
                } else {
                    std::cout << "No groups found." << std::endl;
                }
            } else {
                std::cout << "Error: " << ((res_parts.size() > 1) ? res_parts[1] : "") << std::endl;
            }
        }
        else if (cmd == "list_requests") {
            if (cmd_args.size() < 1) {
                std::cout << "Usage: list_requests <group_id>" << std::endl;
                continue;
            }
            std::string gid = cmd_args[0];
            std::string tracker_cmd = "LIST_REQUESTS|" + session_token + "|" + gid;
            std::string response = send_tracker_cmd(tracker_cmd);
            auto res_parts = split(response, '|');
            if (res_parts[0] == "SUCCESS") {
                if (res_parts.size() > 1 && !res_parts[1].empty()) {
                    auto reqs = split(res_parts[1], ',');
                    std::cout << "Pending requests for group " << gid << ":" << std::endl;
                    for (auto const& r : reqs) {
                        if (!r.empty()) std::cout << " - " << r << std::endl;
                    }
                } else {
                    std::cout << "No pending requests found." << std::endl;
                }
            } else {
                std::cout << "Error: " << ((res_parts.size() > 1) ? res_parts[1] : "") << std::endl;
            }
        }
        else if (cmd == "accept_request") {
            if (cmd_args.size() < 2) {
                std::cout << "Usage: accept_request <group_id> <user_id>" << std::endl;
                continue;
            }
            std::string gid = cmd_args[0];
            std::string target_uid = cmd_args[1];
            std::string tracker_cmd = "ACCEPT_REQUEST|" + session_token + "|" + gid + "|" + target_uid;
            std::string response = send_tracker_cmd(tracker_cmd);
            auto res_parts = split(response, '|');
            std::cout << ((res_parts[0] == "SUCCESS") ? "User approved successfully." : ("Error: " + ((res_parts.size() > 1) ? res_parts[1] : ""))) << std::endl;
        }
        else if (cmd == "logout") {
            if (session_token.empty()) {
                std::cout << "You are not logged in." << std::endl;
                continue;
            }
            std::string tracker_cmd = "LOGOUT|" + session_token;
            std::string response = send_tracker_cmd(tracker_cmd);
            auto res_parts = split(response, '|');
            if (res_parts[0] == "SUCCESS") {
                session_token = "";
                current_user = "";
                {
                    std::lock_guard<std::mutex> lock(client_mutex);
                    shared_files.clear();
                    completed_pieces.clear();
                }
                std::cout << "Logged out successfully. Local files sharing session cleared." << std::endl;
            } else {
                std::cout << "Error: " << ((res_parts.size() > 1) ? res_parts[1] : "") << std::endl;
            }
        }
        else if (cmd == "upload_file") {
            if (cmd_args.size() < 2) {
                std::cout << "Usage: upload_file <group_id> <file_path>" << std::endl;
                continue;
            }
            std::string gid = cmd_args[0];
            std::string filepath = cmd_args[1];

            // Resolve file name
            char* file_copy = strdup(filepath.c_str());
            std::string file_name = basename(file_copy);
            free(file_copy);

            std::cout << "Calculating file hashes... Please wait." << std::endl;
            size_t size = 0;
            std::string overall_hash = "";
            std::vector<std::string> pieces;
            
            if (calculate_file_hashes(filepath, size, overall_hash, pieces)) {
                std::string piece_hashes_hex = "";
                for (auto const& p : pieces) {
                    piece_hashes_hex += p;
                }

                // Register file with Tracker
                std::string tracker_cmd = "UPLOAD_FILE|" + session_token + "|" + gid + "|" + file_name + "|" +
                                         std::to_string(size) + "|" + overall_hash + "|" + piece_hashes_hex + "|" + my_seeder_addr;
                
                std::string response = send_tracker_cmd(tracker_cmd);
                auto res_parts = split(response, '|');
                if (res_parts[0] == "SUCCESS") {
                    std::lock_guard<std::mutex> lock(client_mutex);
                    shared_files[file_name] = filepath;
                    completed_pieces[file_name] = std::vector<bool>(pieces.size(), true);
                    std::cout << "File uploaded and shared successfully!" << std::endl;
                } else {
                    std::cout << "Error: " << ((res_parts.size() > 1) ? res_parts[1] : "Tracker rejected upload") << std::endl;
                }
            } else {
                std::cout << "Error: Cannot open or access file path: " << filepath << std::endl;
            }
        }
        else if (cmd == "list_files") {
            if (cmd_args.size() < 1) {
                std::cout << "Usage: list_files <group_id>" << std::endl;
                continue;
            }
            std::string gid = cmd_args[0];
            std::string tracker_cmd = "LIST_FILES|" + session_token + "|" + gid;
            std::string response = send_tracker_cmd(tracker_cmd);
            auto res_parts = split(response, '|');
            if (res_parts[0] == "SUCCESS") {
                if (res_parts.size() > 1 && !res_parts[1].empty()) {
                    auto files = split(res_parts[1], ',');
                    std::cout << "Files in group " << gid << ":" << std::endl;
                    for (auto const& f : files) {
                        if (f.empty()) continue;
                        auto f_parts = split(f, ':');
                        if (f_parts.size() >= 3) {
                            std::cout << " - " << f_parts[0] << " (Size: " << f_parts[1] << " bytes, SHA1: " << f_parts[2] << ")" << std::endl;
                        }
                    }
                } else {
                    std::cout << "No files found in group." << std::endl;
                }
            } else {
                std::cout << "Error: " << ((res_parts.size() > 1) ? res_parts[1] : "") << std::endl;
            }
        }
        else if (cmd == "download_file") {
            if (cmd_args.size() < 3) {
                std::cout << "Usage: download_file <group_id> <file_name> <destination_path>" << std::endl;
                continue;
            }
            std::string gid = cmd_args[0];
            std::string file_name = cmd_args[1];
            std::string dest_path = cmd_args[2];

            // Request file metadata and seeders
            std::string tracker_cmd = "GET_FILE_INFO|" + session_token + "|" + gid + "|" + file_name;
            std::string response = send_tracker_cmd(tracker_cmd);
            auto res_parts = split(response, '|');

            if (res_parts[0] == "SUCCESS" && res_parts.size() >= 5) {
                size_t file_size = std::stoull(res_parts[1]);
                std::string overall_hash = res_parts[2];
                std::string phashes_hex = res_parts[3];
                std::string seeders_str = res_parts[4];

                std::vector<std::string> expected_piece_hashes;
                for (size_t i = 0; i < phashes_hex.length(); i += 40) {
                    expected_piece_hashes.push_back(phashes_hex.substr(i, 40));
                }

                auto seeds = split(seeders_str, ',');
                std::vector<std::string> seeders_list;
                for (auto const& sd : seeds) {
                    if (!sd.empty()) seeders_list.push_back(sd);
                }

                // Check if pre-allocation file can be opened
                std::ofstream out(dest_path, std::ios::binary);
                if (!out) {
                    std::cout << "Error: Cannot open destination path for writing: " << dest_path << std::endl;
                    continue;
                }
                out.seekp(file_size - 1);
                char zero = 0;
                out.write(&zero, 1);
                out.close();

                // Add to download history
                size_t hist_idx;
                {
                    std::lock_guard<std::mutex> lock(dl_state_mutex);
                    DownloadState ds = {gid, file_name, "D"};
                    download_history.push_back(ds);
                    hist_idx = download_history.size() - 1;
                }

                // Spawn download session as a background thread
                std::cout << "Download started in background. Status: [D] [" << gid << "] " << file_name << std::endl;
                std::thread(start_file_download_session, gid, file_name, dest_path, file_size, overall_hash,
                            expected_piece_hashes, seeders_list, hist_idx).detach();

            } else {
                std::cout << "Error: " << ((res_parts.size() > 1) ? res_parts[1] : "File info unavailable") << std::endl;
            }
        }
        else if (cmd == "show_downloads") {
            std::lock_guard<std::mutex> lock(dl_state_mutex);
            if (download_history.empty()) {
                std::cout << "No download history found." << std::endl;
            } else {
                std::cout << "Downloads status:" << std::endl;
                for (auto const& ds : download_history) {
                    std::string status_lbl = (ds.status == "C") ? "Completed" : ((ds.status == "D") ? "Downloading" : "Failed");
                    std::cout << "[" << ds.status << "] [" << ds.group_id << "] " << ds.file_name << " - " << status_lbl << std::endl;
                }
            }
        }
        else if (cmd == "stop_share") {
            if (cmd_args.size() < 2) {
                std::cout << "Usage: stop_share <group_id> <file_name>" << std::endl;
                continue;
            }
            std::string gid = cmd_args[0];
            std::string file_name = cmd_args[1];

            // Contact tracker to stop seeding
            std::string tracker_cmd = "STOP_SHARE|" + session_token + "|" + gid + "|" + file_name + "|" + my_seeder_addr;
            std::string response = send_tracker_cmd(tracker_cmd);
            auto res_parts = split(response, '|');

            if (res_parts[0] == "SUCCESS") {
                std::lock_guard<std::mutex> lock(client_mutex);
                shared_files.erase(file_name);
                completed_pieces.erase(file_name);
                std::cout << "Stopped sharing and seeding " << file_name << " successfully." << std::endl;
            } else {
                std::cout << "Error: " << ((res_parts.size() > 1) ? res_parts[1] : "Tracker rejected request") << std::endl;
            }
        }
        else {
            std::cout << "Unknown command. Try: create_user, login, create_group, join_group, leave_group, list_groups, list_requests, accept_request, upload_file, list_files, download_file, show_downloads, stop_share, logout, quit" << std::endl;
        }
    }

    return 0;
}
