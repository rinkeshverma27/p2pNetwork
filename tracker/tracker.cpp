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
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include "security.h"

// Structs representing database entities
struct UserRecord {
    std::string user_id;
    int iterations;
    std::string salt_hex;
    std::string derived_key_hex;
};

struct GroupRecord {
    std::string group_id;
    std::string owner_id;
    std::set<std::string> members;
    std::set<std::string> pending_requests;
};

struct FileRecord {
    std::string file_name;
    size_t file_size;
    std::string overall_hash;
    std::vector<std::string> piece_hashes;
    std::set<std::string> seeders; // formatted as "IP:Port"
};

struct SessionInfo {
    std::string user_id;
    time_t expiry_time;
};

// Global State
std::mutex state_mutex;
std::map<std::string, UserRecord> users_db;
std::map<std::string, GroupRecord> groups_db;
// group_id -> (file_name -> FileRecord)
std::map<std::string, std::map<std::string, FileRecord>> files_db;
std::map<std::string, SessionInfo> sessions_db;

// Network Info
std::string my_ip;
uint16_t my_port = 0;
std::string peer_ip;
uint16_t peer_port = 0;
std::string shared_secret = "TrackerSharedSecretAOSAssignment3";
int tracker_no = 0;
bool running = true;
int server_fd = -1;

// Disk storage filenames
std::string users_file;
std::string groups_file;

// Helper: split string by character delimiter
std::vector<std::string> split(const std::string& str, char delim) {
    std::vector<std::string> tokens;
    std::string token;
    std::istringstream tokenStream(str);
    while (std::getline(tokenStream, token, delim)) {
        tokens.push_back(token);
    }
    return tokens;
}

// Write database state to disk
void save_state_to_disk() {
    // Save Users
    std::ofstream uf(users_file);
    if (uf) {
        for (auto const& [uid, user] : users_db) {
            uf << user.user_id << "|" << user.iterations << "|" << user.salt_hex << "|" << user.derived_key_hex << "\n";
        }
    }
    // Save Groups
    std::ofstream gf(groups_file);
    if (gf) {
        for (auto const& [gid, grp] : groups_db) {
            gf << grp.group_id << "|" << grp.owner_id << "|";
            for (auto const& m : grp.members) gf << m << ",";
            gf << "|";
            for (auto const& p : grp.pending_requests) gf << p << ",";
            gf << "\n";
        }
    }
}

// Load database state from disk
void load_state_from_disk() {
    std::ifstream uf(users_file);
    if (uf) {
        std::string line;
        while (std::getline(uf, line)) {
            if (line.empty()) continue;
            auto parts = split(line, '|');
            if (parts.size() >= 4) {
                UserRecord user;
                user.user_id = parts[0];
                user.iterations = std::stoi(parts[1]);
                user.salt_hex = parts[2];
                user.derived_key_hex = parts[3];
                users_db[user.user_id] = user;
            }
        }
    }
    std::ifstream gf(groups_file);
    if (gf) {
        std::string line;
        while (std::getline(gf, line)) {
            if (line.empty()) continue;
            auto parts = split(line, '|');
            if (parts.size() >= 2) {
                GroupRecord grp;
                grp.group_id = parts[0];
                grp.owner_id = parts[1];
                if (parts.size() > 2 && !parts[2].empty()) {
                    auto mems = split(parts[2], ',');
                    for (auto const& m : mems) if (!m.empty()) grp.members.insert(m);
                }
                if (parts.size() > 3 && !parts[3].empty()) {
                    auto pends = split(parts[3], ',');
                    for (auto const& p : pends) if (!p.empty()) grp.pending_requests.insert(p);
                }
                groups_db[grp.group_id] = grp;
            }
        }
    }
    std::cout << "Loaded database: " << users_db.size() << " users, " << groups_db.size() << " groups." << std::endl;
}

// Socket helpers
std::string read_line(int socket_fd) {
    std::string line;
    char c;
    while (running) {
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

// HMAC signature verification for tracker-to-tracker sync channel
std::string compute_sync_hmac(const std::string& timestamp, const std::string& details) {
    std::string data_to_sign = timestamp + "|" + details;
    uint8_t hmac_res[20];
    hmac_sha1((const uint8_t*)shared_secret.c_str(), shared_secret.length(),
              (const uint8_t*)data_to_sign.c_str(), data_to_sign.length(), hmac_res);
    return bytes_to_hex(hmac_res, 20);
}

bool verify_sync_message(const std::vector<std::string>& parts) {
    // Format: SYNC_CMD|<timestamp>|<hmac_hex>|<details...>
    if (parts.size() < 4) return false;
    std::string timestamp_str = parts[1];
    std::string rcvd_hmac = parts[2];
    
    // Reconstruct details
    std::string details = parts[3];
    for (size_t i = 4; i < parts.size(); i++) {
        details += "|" + parts[i];
    }

    // Verify timestamp to prevent replays (allow 60 seconds clock skew)
    time_t msg_time = std::stoll(timestamp_str);
    time_t cur_time = std::time(nullptr);
    if (std::abs(cur_time - msg_time) > 60) {
        std::cerr << "Warning: Sync message rejected due to excessive clock skew (replay attack prevention)." << std::endl;
        return false;
    }

    // Constant-time signature comparison
    std::string computed_hmac = compute_sync_hmac(timestamp_str, details);
    uint8_t a[20], b[20];
    hex_to_bytes(rcvd_hmac, a, 20);
    hex_to_bytes(computed_hmac, b, 20);

    return constant_time_compare(a, b, 20);
}

// Synchronize state action to peer tracker
bool send_sync_event(const std::string& cmd_details) {
    if (peer_ip.empty() || peer_port == 0) return false;
    
    int peer_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (peer_fd < 0) return false;

    // Set short timeout to avoid blocking main thread long
    struct timeval timeout;
    timeout.tv_sec = 2;
    timeout.tv_usec = 0;
    setsockopt(peer_fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    setsockopt(peer_fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

    struct sockaddr_in peer_addr;
    memset(&peer_addr, 0, sizeof(peer_addr));
    peer_addr.sin_family = AF_INET;
    peer_addr.sin_port = htons(peer_port);
    if (inet_pton(AF_INET, peer_ip.c_str(), &peer_addr.sin_addr) <= 0) {
        close(peer_fd);
        return false;
    }

    if (connect(peer_fd, (struct sockaddr*)&peer_addr, sizeof(peer_addr)) < 0) {
        close(peer_fd);
        return false; // peer tracker is offline
    }

    time_t cur_time = std::time(nullptr);
    std::string timestamp_str = std::to_string(cur_time);
    std::string hmac_hex = compute_sync_hmac(timestamp_str, cmd_details);

    std::string sync_msg = "SYNC_CMD|" + timestamp_str + "|" + hmac_hex + "|" + cmd_details + "\n";
    bool success = send_all(peer_fd, sync_msg);
    close(peer_fd);
    return success;
}

// Execute peer tracker state updates (HMAC already verified)
void handle_sync_event_verified(const std::string& details) {
    auto parts = split(details, '|');
    if (parts.empty()) return;

    std::lock_guard<std::mutex> lock(state_mutex);
    std::string type = parts[0];

    if (type == "SYNC_USER" && parts.size() >= 5) {
        UserRecord user;
        user.user_id = parts[1];
        user.iterations = std::stoi(parts[2]);
        user.salt_hex = parts[3];
        user.derived_key_hex = parts[4];
        users_db[user.user_id] = user;
        std::cout << "[Sync] Synchronized registered user: " << user.user_id << std::endl;
        save_state_to_disk();
    }
    else if (type == "SYNC_GROUP" && parts.size() >= 3) {
        std::string gid = parts[1];
        std::string oid = parts[2];
        GroupRecord grp;
        grp.group_id = gid;
        grp.owner_id = oid;
        grp.members.insert(oid);
        groups_db[gid] = grp;
        std::cout << "[Sync] Synchronized group creation: " << gid << " (Owner: " << oid << ")" << std::endl;
        save_state_to_disk();
    }
    else if (type == "SYNC_JOIN" && parts.size() >= 3) {
        std::string gid = parts[1];
        std::string uid = parts[2];
        if (groups_db.find(gid) != groups_db.end()) {
            groups_db[gid].pending_requests.insert(uid);
            std::cout << "[Sync] Synchronized group join request: " << uid << " for group " << gid << std::endl;
            save_state_to_disk();
        }
    }
    else if (type == "SYNC_ACCEPT" && parts.size() >= 3) {
        std::string gid = parts[1];
        std::string uid = parts[2];
        if (groups_db.find(gid) != groups_db.end()) {
            groups_db[gid].pending_requests.erase(uid);
            groups_db[gid].members.insert(uid);
            std::cout << "[Sync] Synchronized group member accept: " << uid << " in group " << gid << std::endl;
            save_state_to_disk();
        }
    }
    else if (type == "SYNC_LEAVE" && parts.size() >= 3) {
        std::string gid = parts[1];
        std::string uid = parts[2];
        if (groups_db.find(gid) != groups_db.end()) {
            groups_db[gid].members.erase(uid);
            groups_db[gid].pending_requests.erase(uid);
            std::cout << "[Sync] Synchronized group leave: " << uid << " from group " << gid << std::endl;
            save_state_to_disk();
        }
    }
    else if (type == "SYNC_UPLOAD" && parts.size() >= 7) {
        std::string gid = parts[1];
        std::string file_name = parts[2];
        size_t size = std::stoull(parts[3]);
        std::string ohash = parts[4];
        std::string phashes_hex = parts[5];
        std::string seeder = parts[6];

        FileRecord& f = files_db[gid][file_name];
        f.file_name = file_name;
        f.file_size = size;
        f.overall_hash = ohash;
        f.seeders.insert(seeder);

        // Piece hashes are separated by commas or parsed out from phashes_hex (length 40 chunks)
        f.piece_hashes.clear();
        for (size_t i = 0; i < phashes_hex.length(); i += 40) {
            f.piece_hashes.push_back(phashes_hex.substr(i, 40));
        }
        std::cout << "[Sync] Synchronized uploaded file seeder: " << seeder << " for " << file_name << std::endl;
    }
    else if (type == "SYNC_STOP_SHARE" && parts.size() >= 4) {
        std::string gid = parts[1];
        std::string file_name = parts[2];
        std::string seeder = parts[3];

        if (files_db.find(gid) != files_db.end() && files_db[gid].find(file_name) != files_db[gid].end()) {
            files_db[gid][file_name].seeders.erase(seeder);
            std::cout << "[Sync] Synchronized stop share of: " << file_name << " by " << seeder << std::endl;
            if (files_db[gid][file_name].seeders.empty()) {
                files_db[gid].erase(file_name);
            }
        }
    }
    else if (type == "SYNC_SESSION" && parts.size() >= 4) {
        std::string token = parts[1];
        std::string uid = parts[2];
        time_t expiry = std::stoll(parts[3]);

        SessionInfo sess;
        sess.user_id = uid;
        sess.expiry_time = expiry;
        sessions_db[token] = sess;
        std::cout << "[Sync] Synchronized session: " << uid << " (Token: " << token << ")" << std::endl;
    }
    else if (type == "SYNC_LOGOUT" && parts.size() >= 2) {
        std::string token = parts[1];
        sessions_db.erase(token);
        std::cout << "[Sync] Synchronized logout of session: " << token << std::endl;
    }
}

// Background sync worker to recover database from peer tracker on startup
void tracker_recovery_sync_thread() {
    std::cout << "[Recovery] Starting recovery handshake with Peer Tracker..." << std::endl;
    int retries = 5;
    while (running && retries > 0) {
        int peer_fd = socket(AF_INET, SOCK_STREAM, 0);
        if (peer_fd >= 0) {
            struct sockaddr_in peer_addr;
            memset(&peer_addr, 0, sizeof(peer_addr));
            peer_addr.sin_family = AF_INET;
            peer_addr.sin_port = htons(peer_port);
            
            if (inet_pton(AF_INET, peer_ip.c_str(), &peer_addr.sin_addr) > 0) {
                if (connect(peer_fd, (struct sockaddr*)&peer_addr, sizeof(peer_addr)) >= 0) {
                    // Send FULL_SYNC_REQ
                    time_t cur_time = std::time(nullptr);
                    std::string timestamp_str = std::to_string(cur_time);
                    std::string cmd = "FULL_SYNC_REQ";
                    std::string hmac_hex = compute_sync_hmac(timestamp_str, cmd);
                    std::string req = "SYNC_CMD|" + timestamp_str + "|" + hmac_hex + "|" + cmd + "\n";
                    
                    if (send_all(peer_fd, req)) {
                        std::cout << "[Recovery] Handshake sent, waiting for database transfer..." << std::endl;
                        while (running) {
                            std::string line = read_line(peer_fd);
                            if (line.empty() || line == "SYNC_END") {
                                break;
                            }
                            auto parts = split(line, '|');
                            if (parts[0] == "USER_DATA" && parts.size() >= 5) {
                                std::lock_guard<std::mutex> lock(state_mutex);
                                UserRecord user;
                                user.user_id = parts[1];
                                user.iterations = std::stoi(parts[2]);
                                user.salt_hex = parts[3];
                                user.derived_key_hex = parts[4];
                                users_db[user.user_id] = user;
                            }
                            else if (parts[0] == "GROUP_DATA" && parts.size() >= 5) {
                                std::lock_guard<std::mutex> lock(state_mutex);
                                GroupRecord grp;
                                grp.group_id = parts[1];
                                grp.owner_id = parts[2];
                                if (!parts[3].empty()) {
                                    auto mems = split(parts[3], ',');
                                    for (auto const& m : mems) if (!m.empty()) grp.members.insert(m);
                                }
                                if (!parts[4].empty()) {
                                    auto pends = split(parts[4], ',');
                                    for (auto const& p : pends) if (!p.empty()) grp.pending_requests.insert(p);
                                }
                                groups_db[grp.group_id] = grp;
                            }
                            else if (parts[0] == "FILE_DATA" && parts.size() >= 7) {
                                std::lock_guard<std::mutex> lock(state_mutex);
                                std::string gid = parts[1];
                                std::string file_name = parts[2];
                                size_t size = std::stoull(parts[3]);
                                std::string ohash = parts[4];
                                std::string phashes = parts[5];
                                std::string seeders_str = parts[6];

                                FileRecord& f = files_db[gid][file_name];
                                f.file_name = file_name;
                                f.file_size = size;
                                f.overall_hash = ohash;
                                f.piece_hashes.clear();
                                for (size_t i = 0; i < phashes.length(); i += 40) {
                                    f.piece_hashes.push_back(phashes.substr(i, 40));
                                }
                                auto seeds = split(seeders_str, ',');
                                for (auto const& s : seeds) if (!s.empty()) f.seeders.insert(s);
                            }
                        }
                        std::cout << "[Recovery] Database synchronization completed successfully!" << std::endl;
                        {
                            std::lock_guard<std::mutex> lock(state_mutex);
                            save_state_to_disk();
                        }
                        close(peer_fd);
                        return;
                    }
                    close(peer_fd);
                }
            }
        }
        retries--;
        std::cout << "[Recovery] Peer Tracker offline or busy. Retrying in 4 seconds... (Retries left: " << retries << ")" << std::endl;
        std::this_thread::sleep_for(std::chrono::seconds(4));
    }
    std::cout << "[Recovery] Completed offline check. Starting standalone mode." << std::endl;
}

// Session validation helper
bool validate_session(const std::string& token, std::string& user_id_out) {
    if (sessions_db.find(token) == sessions_db.end()) return false;
    SessionInfo info = sessions_db[token];
    if (info.expiry_time < std::time(nullptr)) {
        sessions_db.erase(token); // expired
        return false;
    }
    user_id_out = info.user_id;
    return true;
}

// Main Client Request Handler
void handle_client_connection(int client_fd) {
    while (running) {
        std::string req = read_line(client_fd);
        if (req.empty()) break;

        auto parts = split(req, '|');
        if (parts.empty()) continue;

        std::string cmd = parts[0];
        
        // Handle Sync messages from peer tracker
        if (cmd == "SYNC_CMD") {
            if (verify_sync_message(parts)) {
                // Reconstruct sync details
                std::string details = parts[3];
                for (size_t i = 4; i < parts.size(); i++) {
                    details += "|" + parts[i];
                }
                
                // If it is a full sync request
                if (details == "FULL_SYNC_REQ") {
                    std::cout << "[Sync] Servicing FULL state sync request..." << std::endl;
                    std::lock_guard<std::mutex> lock(state_mutex);
                    std::string sync_payload = "";
                    for (auto const& [uid, user] : users_db) {
                        sync_payload += "USER_DATA|" + user.user_id + "|" + std::to_string(user.iterations) + "|" + user.salt_hex + "|" + user.derived_key_hex + "\n";
                    }
                    for (auto const& [gid, grp] : groups_db) {
                        sync_payload += "GROUP_DATA|" + grp.group_id + "|" + grp.owner_id + "|";
                        for (auto const& m : grp.members) sync_payload += m + ",";
                        sync_payload += "|";
                        for (auto const& p : grp.pending_requests) sync_payload += p + ",";
                        sync_payload += "\n";
                    }
                    for (auto const& [gid, file_map] : files_db) {
                        for (auto const& [fname, file] : file_map) {
                            std::string phashes = "";
                            for (auto const& ph : file.piece_hashes) phashes += ph;
                            std::string seeds = "";
                            for (auto const& sd : file.seeders) seeds += sd + ",";
                            sync_payload += "FILE_DATA|" + gid + "|" + file.file_name + "|" + std::to_string(file.file_size) + "|" + file.overall_hash + "|" + phashes + "|" + seeds + "\n";
                        }
                    }
                    sync_payload += "SYNC_END\n";
                    send_all(client_fd, sync_payload);
                } else {
                    handle_sync_event_verified(details);
                }
            } else {
                std::cerr << "Warning: Rogue tracker attempted injection or sync signature verification failed!" << std::endl;
            }
            break; // tracker-tracker sync is short lived connection
        }

        // --- Standard Client Commands ---
        std::string response = "ERROR|Unknown command";

        if (cmd == "CREATE_USER" && parts.size() >= 3) {
            std::string uid = parts[1];
            std::string pass = parts[2];

            std::lock_guard<std::mutex> lock(state_mutex);
            if (users_db.find(uid) != users_db.end()) {
                response = "ERROR|User already exists";
            } else {
                // Step 4: CSPRNG Salt generation
                uint8_t salt[16];
                generate_random_bytes(salt, 16);

                // Step 3: PBKDF2 with >= 10,000 iterations
                int iterations = 10000;
                uint8_t derived_key[20];
                pbkdf2_hmac_sha1(pass, salt, iterations, derived_key);

                // Step 5: stored credential format
                UserRecord user;
                user.user_id = uid;
                user.iterations = iterations;
                user.salt_hex = bytes_to_hex(salt, 16);
                user.derived_key_hex = bytes_to_hex(derived_key, 20);

                users_db[uid] = user;
                save_state_to_disk();

                // Propagate User creation via sync
                std::string sync_detail = "SYNC_USER|" + uid + "|" + std::to_string(iterations) + "|" + user.salt_hex + "|" + user.derived_key_hex;
                std::thread(send_sync_event, sync_detail).detach();

                response = "SUCCESS|User created successfully";
                std::cout << "User registered: " << uid << std::endl;
            }
        }
        else if (cmd == "LOGIN" && parts.size() >= 3) {
            std::string uid = parts[1];
            std::string pass = parts[2];

            std::lock_guard<std::mutex> lock(state_mutex);
            if (users_db.find(uid) == users_db.end()) {
                response = "ERROR|User not registered";
            } else {
                UserRecord user = users_db[uid];
                uint8_t salt[16];
                hex_to_bytes(user.salt_hex, salt, 16);

                // Step 7: Login verification flow (constant-time check)
                uint8_t input_derived_key[20];
                pbkdf2_hmac_sha1(pass, salt, user.iterations, input_derived_key);

                uint8_t stored_derived_key[20];
                hex_to_bytes(user.derived_key_hex, stored_derived_key, 20);

                if (constant_time_compare(input_derived_key, stored_derived_key, 20)) {
                    // Step 8: Session token generation
                    uint8_t token_bytes[16];
                    generate_random_bytes(token_bytes, 16);
                    std::string session_token = bytes_to_hex(token_bytes, 16);

                    SessionInfo sess;
                    sess.user_id = uid;
                    sess.expiry_time = std::time(nullptr) + 3600; // 1 hour validity
                    sessions_db[session_token] = sess;

                    // Propagate Session creation via sync
                    std::string sync_detail = "SYNC_SESSION|" + session_token + "|" + uid + "|" + std::to_string(sess.expiry_time);
                    std::thread(send_sync_event, sync_detail).detach();

                    response = "SUCCESS|" + session_token;
                    std::cout << "User logged in: " << uid << " (Token: " << session_token << ")" << std::endl;
                } else {
                    response = "ERROR|Incorrect password";
                    std::cout << "Login failed for " << uid << ": incorrect password" << std::endl;
                }
            }
        }
        else if (cmd == "CREATE_GROUP" && parts.size() >= 3) {
            std::string token = parts[1];
            std::string gid = parts[2];
            std::string uid;

            std::lock_guard<std::mutex> lock(state_mutex);
            if (!validate_session(token, uid)) {
                response = "ERROR|Invalid or expired session. Please login again.";
            } else if (groups_db.find(gid) != groups_db.end()) {
                response = "ERROR|Group already exists";
            } else {
                GroupRecord grp;
                grp.group_id = gid;
                grp.owner_id = uid;
                grp.members.insert(uid);
                groups_db[gid] = grp;
                save_state_to_disk();

                std::string sync_detail = "SYNC_GROUP|" + gid + "|" + uid;
                std::thread(send_sync_event, sync_detail).detach();

                response = "SUCCESS|Group created successfully";
                std::cout << "Group created: " << gid << " by owner " << uid << std::endl;
            }
        }
        else if (cmd == "JOIN_GROUP" && parts.size() >= 3) {
            std::string token = parts[1];
            std::string gid = parts[2];
            std::string uid;

            std::lock_guard<std::mutex> lock(state_mutex);
            if (!validate_session(token, uid)) {
                response = "ERROR|Invalid or expired session";
            } else if (groups_db.find(gid) == groups_db.end()) {
                response = "ERROR|Group does not exist";
            } else {
                GroupRecord& grp = groups_db[gid];
                if (grp.members.find(uid) != grp.members.end()) {
                    response = "ERROR|You are already a member of this group";
                } else if (grp.pending_requests.find(uid) != grp.pending_requests.end()) {
                    response = "ERROR|Join request already pending";
                } else {
                    grp.pending_requests.insert(uid);
                    save_state_to_disk();

                    std::string sync_detail = "SYNC_JOIN|" + gid + "|" + uid;
                    std::thread(send_sync_event, sync_detail).detach();

                    response = "SUCCESS|Request to join group submitted";
                    std::cout << "User " << uid << " requested to join group " << gid << std::endl;
                }
            }
        }
        else if (cmd == "LEAVE_GROUP" && parts.size() >= 3) {
            std::string token = parts[1];
            std::string gid = parts[2];
            std::string uid;

            std::lock_guard<std::mutex> lock(state_mutex);
            if (!validate_session(token, uid)) {
                response = "ERROR|Invalid or expired session";
            } else if (groups_db.find(gid) == groups_db.end()) {
                response = "ERROR|Group does not exist";
            } else {
                GroupRecord& grp = groups_db[gid];
                if (grp.members.find(uid) == grp.members.end()) {
                    response = "ERROR|You are not a member of this group";
                } else {
                    grp.members.erase(uid);
                    save_state_to_disk();

                    std::string sync_detail = "SYNC_LEAVE|" + gid + "|" + uid;
                    std::thread(send_sync_event, sync_detail).detach();

                    response = "SUCCESS|Left group successfully";
                    std::cout << "User " << uid << " left group " << gid << std::endl;
                }
            }
        }
        else if (cmd == "LIST_GROUPS" && parts.size() >= 2) {
            std::string token = parts[1];
            std::string uid;

            std::lock_guard<std::mutex> lock(state_mutex);
            if (!validate_session(token, uid)) {
                response = "ERROR|Invalid or expired session";
            } else {
                std::string list_res = "";
                for (auto const& [gid, grp] : groups_db) {
                    list_res += gid + ",";
                }
                response = "SUCCESS|" + list_res;
            }
        }
        else if (cmd == "LIST_REQUESTS" && parts.size() >= 3) {
            std::string token = parts[1];
            std::string gid = parts[2];
            std::string uid;

            std::lock_guard<std::mutex> lock(state_mutex);
            if (!validate_session(token, uid)) {
                response = "ERROR|Invalid or expired session";
            } else if (groups_db.find(gid) == groups_db.end()) {
                response = "ERROR|Group does not exist";
            } else if (groups_db[gid].owner_id != uid) {
                response = "ERROR|Only the group owner can view pending requests";
            } else {
                std::string req_res = "";
                for (auto const& r : groups_db[gid].pending_requests) {
                    req_res += r + ",";
                }
                response = "SUCCESS|" + req_res;
            }
        }
        else if (cmd == "ACCEPT_REQUEST" && parts.size() >= 4) {
            std::string token = parts[1];
            std::string gid = parts[2];
            std::string target_uid = parts[3];
            std::string uid;

            std::lock_guard<std::mutex> lock(state_mutex);
            if (!validate_session(token, uid)) {
                response = "ERROR|Invalid or expired session";
            } else if (groups_db.find(gid) == groups_db.end()) {
                response = "ERROR|Group does not exist";
            } else if (groups_db[gid].owner_id != uid) {
                response = "ERROR|Only the group owner can accept requests";
            } else if (groups_db[gid].pending_requests.find(target_uid) == groups_db[gid].pending_requests.end()) {
                response = "ERROR|No pending request from this user";
            } else {
                groups_db[gid].pending_requests.erase(target_uid);
                groups_db[gid].members.insert(target_uid);
                save_state_to_disk();

                std::string sync_detail = "SYNC_ACCEPT|" + gid + "|" + target_uid;
                std::thread(send_sync_event, sync_detail).detach();

                response = "SUCCESS|Request accepted. User added to group.";
                std::cout << "User " << target_uid << " join request accepted in " << gid << std::endl;
            }
        }
        else if (cmd == "LOGOUT" && parts.size() >= 2) {
            std::string token = parts[1];
            std::lock_guard<std::mutex> lock(state_mutex);
            if (sessions_db.find(token) != sessions_db.end()) {
                std::string uid = sessions_db[token].user_id;
                sessions_db.erase(token);

                // Propagate Session logout via sync
                std::string sync_detail = "SYNC_LOGOUT|" + token;
                std::thread(send_sync_event, sync_detail).detach();

                response = "SUCCESS|Logged out successfully";
                std::cout << "User logged out: " << uid << std::endl;
            } else {
                response = "ERROR|Session not found";
            }
        }
        else if (cmd == "UPLOAD_FILE" && parts.size() >= 8) {
            std::string token = parts[1];
            std::string gid = parts[2];
            std::string file_name = parts[3];
            size_t file_size = std::stoull(parts[4]);
            std::string overall_hash = parts[5];
            std::string piece_hashes_hex = parts[6];
            std::string seeder_ip_port = parts[7];
            std::string uid;

            std::lock_guard<std::mutex> lock(state_mutex);
            if (!validate_session(token, uid)) {
                response = "ERROR|Invalid or expired session";
            } else if (groups_db.find(gid) == groups_db.end()) {
                response = "ERROR|Group does not exist";
            } else if (groups_db[gid].members.find(uid) == groups_db[gid].members.end()) {
                response = "ERROR|You must be a member of this group to share files";
            } else {
                FileRecord& f = files_db[gid][file_name];
                f.file_name = file_name;
                f.file_size = file_size;
                f.overall_hash = overall_hash;
                f.seeders.insert(seeder_ip_port);

                f.piece_hashes.clear();
                for (size_t i = 0; i < piece_hashes_hex.length(); i += 40) {
                    f.piece_hashes.push_back(piece_hashes_hex.substr(i, 40));
                }

                // Propagate file upload seeder
                std::string sync_detail = "SYNC_UPLOAD|" + gid + "|" + file_name + "|" + std::to_string(file_size) + "|" + overall_hash + "|" + piece_hashes_hex + "|" + seeder_ip_port;
                std::thread(send_sync_event, sync_detail).detach();

                response = "SUCCESS|File registered and shared successfully";
                std::cout << "File uploaded: " << file_name << " in group " << gid << " by seeder " << seeder_ip_port << std::endl;
            }
        }
        else if (cmd == "LIST_FILES" && parts.size() >= 3) {
            std::string token = parts[1];
            std::string gid = parts[2];
            std::string uid;

            std::lock_guard<std::mutex> lock(state_mutex);
            if (!validate_session(token, uid)) {
                response = "ERROR|Invalid or expired session";
            } else if (groups_db.find(gid) == groups_db.end()) {
                response = "ERROR|Group does not exist";
            } else if (groups_db[gid].members.find(uid) == groups_db[gid].members.end()) {
                response = "ERROR|You must be a member of this group to view files";
            } else {
                std::string files_res = "";
                if (files_db.find(gid) != files_db.end()) {
                    for (auto const& [fname, file] : files_db[gid]) {
                        files_res += fname + ":" + std::to_string(file.file_size) + ":" + file.overall_hash + ",";
                    }
                }
                response = "SUCCESS|" + files_res;
            }
        }
        else if (cmd == "GET_FILE_INFO" && parts.size() >= 4) {
            std::string token = parts[1];
            std::string gid = parts[2];
            std::string file_name = parts[3];
            std::string uid;

            std::lock_guard<std::mutex> lock(state_mutex);
            if (!validate_session(token, uid)) {
                response = "ERROR|Invalid or expired session";
            } else if (groups_db.find(gid) == groups_db.end()) {
                response = "ERROR|Group does not exist";
            } else if (groups_db[gid].members.find(uid) == groups_db[gid].members.end()) {
                response = "ERROR|You must be a member of this group to download files";
            } else if (files_db.find(gid) == files_db.end() || files_db[gid].find(file_name) == files_db[gid].end()) {
                response = "ERROR|File not shared in this group";
            } else {
                FileRecord file = files_db[gid][file_name];
                std::string piece_hashes_concat = "";
                for (auto const& ph : file.piece_hashes) {
                    piece_hashes_concat += ph;
                }
                std::string seeders_concat = "";
                for (auto const& sd : file.seeders) {
                    seeders_concat += sd + ",";
                }
                response = "SUCCESS|" + std::to_string(file.file_size) + "|" + file.overall_hash + "|" + piece_hashes_concat + "|" + seeders_concat;
            }
        }
        else if (cmd == "STOP_SHARE" && parts.size() >= 4) {
            std::string token = parts[1];
            std::string gid = parts[2];
            std::string file_name = parts[3];
            std::string uid;

            std::lock_guard<std::mutex> lock(state_mutex);
            if (!validate_session(token, uid)) {
                response = "ERROR|Invalid or expired session";
            } else if (files_db.find(gid) == files_db.end() || files_db[gid].find(file_name) == files_db[gid].end()) {
                response = "ERROR|File not shared in this group";
            } else {
                // Find and remove seeder associated with this user
                // To keep track, let's look for seeders, wait, we don't have the seeder IP:Port here.
                // The client will send its seeder IP:Port as the 5th argument! Let's handle it.
                std::string client_seeder = (parts.size() >= 5) ? parts[4] : "";
                if (!client_seeder.empty()) {
                    files_db[gid][file_name].seeders.erase(client_seeder);
                    
                    std::string sync_detail = "SYNC_STOP_SHARE|" + gid + "|" + file_name + "|" + client_seeder;
                    std::thread(send_sync_event, sync_detail).detach();

                    if (files_db[gid][file_name].seeders.empty()) {
                        files_db[gid].erase(file_name);
                    }
                    response = "SUCCESS|Stopped sharing file successfully";
                    std::cout << "Stopped sharing file: " << file_name << " by " << client_seeder << std::endl;
                } else {
                    response = "ERROR|Missing client seeder address";
                }
            }
        }

        send_all(client_fd, response + "\n");
    }
    close(client_fd);
}

// Thread to process incoming client and sync tracker connections
void connection_acceptor_thread() {
    struct sockaddr_in serv_addr;
    server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) {
        std::cerr << "Error creating socket" << std::endl;
        std::exit(1);
    }
    
    int opt = 1;
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    memset(&serv_addr, 0, sizeof(serv_addr));
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(my_port);
    if (inet_pton(AF_INET, my_ip.c_str(), &serv_addr.sin_addr) <= 0) {
        std::cerr << "Invalid local IP: " << my_ip << std::endl;
        std::exit(1);
    }

    if (bind(server_fd, (struct sockaddr*)&serv_addr, sizeof(serv_addr)) < 0) {
        std::cerr << "Error binding to port " << my_port << std::endl;
        std::exit(1);
    }

    if (listen(server_fd, 20) < 0) {
        std::cerr << "Error listening" << std::endl;
        std::exit(1);
    }

    std::cout << "Tracker " << tracker_no << " listening on " << my_ip << ":" << my_port << std::endl;

    while (running) {
        struct sockaddr_in client_addr;
        socklen_t client_len = sizeof(client_addr);
        int client_fd = accept(server_fd, (struct sockaddr*)&client_addr, &client_len);
        if (client_fd < 0) {
            if (!running) break;
            continue;
        }
        std::thread(handle_client_connection, client_fd).detach();
    }
}

int main(int argc, char* argv[]) {
    if (argc < 3) {
        std::cerr << "Usage: ./tracker tracker_info.txt tracker_no" << std::endl;
        return 1;
    }

    std::string info_file = argv[1];
    tracker_no = std::stoi(argv[2]);

    if (tracker_no != 1 && tracker_no != 2) {
        std::cerr << "Error: tracker_no must be 1 or 2." << std::endl;
        return 1;
    }

    users_file = "tracker" + std::to_string(tracker_no) + "_users.txt";
    groups_file = "tracker" + std::to_string(tracker_no) + "_groups.txt";

    // Parse tracker_info.txt
    std::ifstream infile(info_file);
    if (!infile) {
        std::cerr << "Error opening tracker info file: " << info_file << std::endl;
        return 1;
    }

    std::string line1, line2, line3;
    if (!std::getline(infile, line1) || !std::getline(infile, line2)) {
        std::cerr << "Error: tracker_info.txt must contain at least 2 lines of tracker addresses." << std::endl;
        return 1;
    }
    
    // Optional Line 3 for shared secret
    if (std::getline(infile, line3) && !line3.empty()) {
        shared_secret = line3;
    }

    // Extract address structures
    auto parts1 = split(line1, ':');
    auto parts2 = split(line2, ':');
    if (parts1.size() < 2 || parts2.size() < 2) {
        std::cerr << "Error parsing tracker info addresses. Format must be IP:PORT" << std::endl;
        return 1;
    }

    if (tracker_no == 1) {
        my_ip = parts1[0];
        my_port = std::stoi(parts1[1]);
        peer_ip = parts2[0];
        peer_port = std::stoi(parts2[1]);
    } else {
        my_ip = parts2[0];
        my_port = std::stoi(parts2[1]);
        peer_ip = parts1[0];
        peer_port = std::stoi(parts1[1]);
    }

    // Load state from local disk to initialize maps
    load_state_from_disk();

    // Start Socket acceptor thread
    std::thread acceptor(connection_acceptor_thread);

    // Start Recovery sync thread (tries to sync from peer tracker)
    std::thread recovery(tracker_recovery_sync_thread);
    recovery.detach();

    // Tracker Console reader loop
    std::cout << "Tracker started. Type 'quit' to shutdown tracker." << std::endl;
    std::string user_input;
    while (running) {
        std::cout << "> " << std::flush;
        if (!std::getline(std::cin, user_input)) break;
        if (user_input == "quit") {
            std::cout << "Shutting down tracker..." << std::endl;
            running = false;
            break;
        }
    }

    // Shutdown cleanup
    if (server_fd != -1) {
        close(server_fd);
    }
    acceptor.join();
    return 0;
}
