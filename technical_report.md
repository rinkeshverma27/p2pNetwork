# Technical Report: Secure C++ P2P Distributed File Sharing Network

## 1. Executive Summary

This report outlines the implementation approach, architectural paradigms, cryptographic security protocols, and operational workflows of a custom Peer-to-Peer (P2P) Distributed File Sharing system built from scratch in C++17. 

By avoiding high-level system libraries and relying strictly on low-level Linux sockets, POSIX threads, and standard file operations, this implementation demonstrates full build-from-scratch feasibility. Crucially, the system introduces modern security layers (HMAC, PBKDF2-HMAC-SHA1, CSPRNGs, constant-time comparisons, and timestamp-based message signing) to defend against rogue tracker injection, replay attacks, and timing side-channel attacks.

---

## 2. System Architecture & Component Interactions

The network topology consists of exactly two tracker servers (providing distributed state synchronization and peer discovery) and multiple seeders/leechers (clients) that interact with the trackers for coordination and exchange raw binary data pieces directly with each other:

```mermaid
graph TD
    Client1[Client Peer A] <-->|Client-to-Client Piece Exchange| Client2[Client Peer B]
    Client1 <-->|Auth, Metadata, Seeders List| Tracker1[Active Tracker 1]
    Client2 <-->|Auth, Metadata, Seeders List| Tracker1
    Tracker1 <-->|HMAC-Signed Sync & Recovery| Tracker2[Active Tracker 2]
```

### Component Breakdown
1. **Client System**:
   - **User Shell Interface**: An interactive loop reading console inputs, normalizing spacing/underscores, and invoking internal handlers.
   - **Peer Listening Thread**: A TCP server listening on the client's seeding port. It spawns connection handlers to service piece-sharing requests from other clients.
   - **Parallel Downloader Manager**: A multithreaded engine that coordinates concurrent chunk downloads from multiple seeders using thread-safe queues and integrity verification.
2. **Tracker System**:
   - **Listener Thread**: A TCP server that decodes client commands, manages sessions, and handles peer updates.
   - **In-Memory State Maps**: Structured databases representing users, groups, files, and active sessions, fully protected by standard mutexes.
   - **Tracker-to-Tracker Sync Engine**: An asynchronous TCP interface that signs state modifications with HMAC-SHA1 signatures and propagates them to the peer tracker.
   - **Offline Recovery Thread**: An automated background routine that attempts to establish connection with the other tracker on startup, requesting a full database clone if it is active.

---

## 3. Cryptographic Layer Design

The system implements a robust cryptographic layer entirely from standard operations (XOR, raw memory manipulation, and standard math), strictly using standard library components:

```
[Plaintext Password] 
       │
       ▼
 [PBKDF2-HMAC-SHA1] <── [16 Random CSPRNG Bytes] (From /dev/urandom)
       │
       ▼
 [Derived Key Hex] (40 Chars)
```

### 3.1 CSPRNG (Salt and Session Token Generation)
Using standard algorithms like `rand()` or `srand(time(NULL))` is highly insecure due to low entropy and predictable seeds. To establish an industry-grade Cryptographically Secure Pseudorandom Number Generator, we interface directly with the kernel's entropy pool by reading from `/dev/urandom`:
- **Salt Length**: 16 bytes (32-character hex).
- **Session Token Length**: 16 bytes (32-character hex).
- **Execution**:
  ```cpp
  void generate_random_bytes(uint8_t* buffer, size_t len) {
      std::ifstream urandom("/dev/urandom", std::ios::binary);
      urandom.read((char*)buffer, len);
  }
  ```

### 3.2 PBKDF2-HMAC-SHA1 Key Derivation
To protect passwords against dictionary attacks and precomputed rainbow tables, we implement PBKDF2-HMAC-SHA1:
- **Hash function**: SHA-1 ($20$-byte block size).
- **Parameters**: 16-byte random salt, $c = 10,000$ iterations, and a desired key length of 20 bytes (matching 1 block).
- **Key Derivation Flow**:
  1. $U_1 = \text{HMAC-SHA1}(\text{password}, \text{salt} \parallel \text{0x00000001})$
  2. $U_2 = \text{HMAC-SHA1}(\text{password}, U_1)$
  3. $U_i = \text{HMAC-SHA1}(\text{password}, U_{i-1})$
  4. Output $T_1 = U_1 \oplus U_2 \oplus \dots \oplus U_{10000}$
- By repeating this hashing cycle 10,000 times, the cost of brute-forcing credentials increases exponentially, while validating a login remains sub-second for a normal user.

### 3.3 Defense Against Timing Side-Channel Attacks
Standard string comparisons or POSIX `memcmp` return immediately on the first byte mismatch. An attacker can carefully measure response latency over a network to statistically reconstruct a user's password hash byte-by-byte. 
To completely mitigate timing attacks, the system utilizes a **constant-time memory comparison**:
```cpp
bool constant_time_compare(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= a[i] ^ b[i];
    }
    return diff == 0;
}
```
This ensures the instruction execution path and latency remain perfectly identical, irrespective of where or if a byte mismatch is encountered.

---

## 4. Tracker State Synchronization & Recovery

```
Tracker A (State Update)
       │
       ├─► Compute current time (Timestamp)
       ├─► Compute HMAC = HMAC-SHA1(SharedSecret, Timestamp || Payload)
       │
       ▼
 [SYNC_CMD | Timestamp | HMAC | Payload] ──► TCP Socket ──► Tracker B
                                                               │
                                         ┌─────────────────────┘
                                         ▼
                               Verify Timestamp (Anti-Replay)
                               Verify HMAC (Constant-time Compare)
                               Execute Update & Write Disk
```

### 4.1 Real-Time Synchronization Protocol
When a state mutation occurs on a tracker (e.g., registration, group creation, member joins, files upload/removal), the local tracker attempts to connect to the peer tracker's designated IP:Port.
- **HMAC Authentication**: The tracker serializes the update payload and computes an HMAC signature using a shared secret.
- **Replay Attack Prevention**: The packet includes the Unix time of transmission. The receiving tracker discards any packet where the timestamp differs by more than 60 seconds from its local clock, preventing attackers from intercepting and re-playing synchronization packets.

### 4.2 Offline Recovery Mechanism
A tracker may temporarily crash or undergo network partition. To recover lost state when it comes back online, we implement a **recovery thread**:
1. On tracker boot, it starts in standalone mode and initiates a background recovery thread.
2. The thread attempts to open a connection to the peer tracker and submits an authenticated `FULL_SYNC_REQ` packet.
3. The peer tracker, upon verifying the signature, reads its in-memory database and serializes its entire state (users, groups, and shared files).
4. The recovery tracker parses these payloads, updates its in-memory databases, and writes the state to its local storage files (e.g., `tracker1_users.txt`), ensuring complete high-availability redundancy.

---

## 5. Parallel Downloading & Piece Selection Strategy

### 5.1 Pre-Allocation Design
To avoid disk fragmentation and expensive OS file extensions during active downloads, the client immediately pre-allocates the target file size on disk as soon as it obtains metadata from the tracker. It opens the output file in binary mode, seeks to the offset `file_size - 1`, writes a single null byte, and closes it. This ensures all pieces can be written concurrently at their respective offsets.

### 5.2 Piece Rarity and Load-Balancing Selection
When downloading starts:
1. The downloading client queries all active seeders for their available piece bitmask using `GET_PIECE_MASK|<file_name>\n`.
2. A thread-safe queue containing all pending piece indices ($0 \dots N-1$) is initialized.
3. The client spawns 5 concurrent worker threads.
4. Each worker thread pops a piece index from the queue, scans the collected seeder bitmasks to find which peers possess that piece, and **randomly selects one eligible peer**. This simple randomized selection acts as a natural load-balancer, preventing any single seeder from becoming a bottleneck.

### 5.3 In-Flight Piece Seeding (P2P Mesh)
Clients operate as seeders even before a file is completely downloaded! If a peer connects to a client and requests piece $X$ of file $Y$, the client checks its in-memory piece mask. If it has completed piece $X$, it opens the destination file, reads the 512KB block at offset `X * 512KB`, and streams it back. This creates a true, self-sustaining mesh.

---

## 6. Custom Application Protocols

All transactions run over raw TCP sockets using our lightweight, custom protocols:

### Client-Tracker Interface (ASCII line-based)
- Format: `COMMAND_NAME | Argument1 | Argument2 | ... \n`
- Examples:
  - `CREATE_USER | rinkesh | pass123`
  - `LOGIN | rinkesh | pass123` -> Returns `SUCCESS | <16-byte CSPRNG Session Token Hex>`
  - `UPLOAD_FILE | <token> | groupA | video.mp4 | 10485760 | <overall_hash> | <piece_hashes> | 127.0.0.1:9000`

### Client-Client Piece Sharing Interface (Hybrid string/binary)
- **Get Piece Mask**: `GET_PIECE_MASK|<file_name>\n` returns `SUCCESS|<bitmask_string_of_0s_and_1s>\n`.
- **Get Piece Block**: `GET_PIECE|<file_name>|<piece_idx>\n` returns a header `OK|<block_size>\n` followed by exactly `<block_size>` bytes of raw binary data. This hybrid layout prevents byte-splitting conflicts since the receiver parses the exact size first, then invokes a robust `recv()` loop to swallow the raw bytes directly.

---

## 7. Challenges & Solutions Implemented

### 7.1 Challenge: Handling Large Files (up to 1GB) Without Memory Bloat
- **Problem**: Traditional hashing algorithms load the entire file into memory before computing hashes, which easily exhausts heap space on large files.
- **Solution**: We implemented an incremental file processor. The client reads files block-by-block using a **512KB buffer**, computes individual piece SHA-1 hashes, and appends them to a growing string. The overall file hash is then computed by hashing the concatenated piece hashes. This limits maximum runtime memory usage to exactly 512KB, handling 1GB+ files cleanly.

### 7.2 Challenge: Binary Data Over Socket Corrupting String Delimiters
- **Problem**: If binary data chunks contain the character `|` or newlines (`\n`), standard split-based parsers will truncate or break the payload.
- **Solution**: Designed a hybrid TCP frame. The seeder sends the exact byte-count of the chunk as an ASCII header, followed by a newline, and then writes the raw bytes directly into the stream. The downloader parses the header, reads the exact size, and calls a loop-safe `read_exactly` block to ingest the raw binary payload directly, bypassing string splitting altogether.

---

## 8. References & Consulted Materials

1. **RFC 2104 - HMAC**: Keyed-Hashing for Message Authentication (for standard HMAC verification).
2. **RFC 2898 - PBKDF2**: Password-Based Cryptography Specification Version 2.0 (for KDF block loops).
3. **FIPS PUB 180-1 - Secure Hash Standard (SHA-1)**: Core transforms and padding structure.
4. **POSIX Sockets Programming**: Standard system call APIs (`socket`, `bind`, `listen`, `accept`, `send`, `recv`, `setsockopt`).
