#include <iostream>
#include <fstream>
#include <vector>
#include <array>
#include <cstring>
#include <atomic>
#include <thread>
#include <random>
#include <cstdint>
#include <cstdio>
#include <csignal>
#include <chrono>
#include <algorithm>
#include <cmath>
#include <cctype>
#include <sstream>
#include <portaudio.h>
#include <opus/opus.h>
#include <speex/speex_preprocess.h>

#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
    #include <conio.h>
    #pragma comment(lib, "ws2_32.lib")
    using socket_t = SOCKET;
    #define CLOSE_SOCKET closesocket
    #define SLEEP_MS(ms) std::this_thread::sleep_for(std::chrono::milliseconds(ms))
#else
    #include <sys/socket.h>
    #include <netinet/in.h>
    #include <arpa/inet.h>
    #include <netdb.h>
    #include <unistd.h>
    #include <termios.h>
    #include <sys/select.h>
    using socket_t = int;
    #define CLOSE_SOCKET close
    #define INVALID_SOCKET -1
    #define SLEEP_MS(ms) ((void)0)
#endif

constexpr int SAMPLE_RATE = 48000, FRAMES = 480;
constexpr size_t FRAME_BYTES = FRAMES * sizeof(float), MAX_PKT = 512, JITTER_MAX = 12, TX_RING_MAX = 8;
constexpr uint8_t PKT_AUDIO = 0xAA, PKT_KEEPALIVE = 0x00, PKT_PING = 0x01, PKT_PONG = 0x02;

static std::atomic<bool> g_sigint{false};
static void sigHandler(int) { g_sigint.store(true, std::memory_order_relaxed); }

struct Config {
    int local_port = 50000, bitrate = 32000, jitter_target = 2, peer_port = 0, stun_port = 3478, noise_suppress = -25;
    std::string room, peer_ip, stun_host = "stun.cloudflare.com", secret_key = "change_me_secret";
    bool stun_enable = true, denoise = true, agc = true, start_muted = false, start_deafened = false, encrypt = false;
};

int safeStoi(const std::string& s, int fb) {
    try { return s.empty() ? fb : std::stoi(s); } catch (...) { return fb; }
}

Config loadConfig(const std::string& path = "voice.conf") {
    Config cfg;
    std::ifstream f(path);
    if (!f) {
        std::ofstream(path) << "# Комната для автообмена IP:Port (оставьте пустым для ручного ввода)\nroom = \n\n"
            << "# Сетевые настройки\nlocal_port = 50000\nbitrate = 32000\njitter_target = 2\n\n"
            << "# Прямой адрес собеседника (если не используется room)\npeer_ip = \npeer_port = \n\n"
            << "# STUN (0/1)\nstun_enable = 1\nstun_host = stun.cloudflare.com\nstun_port = 3478\n\n"
            << "# Звук и SpeexDSP\ndenoise = 1\nnoise_suppress = -25\nagc = 1\nstart_muted = 0\nstart_deafened = 0\n\n"
            << "# Шифрование (используется и для защиты IP в комнате, и для голоса)\nencrypt = 0\nsecret_key = change_me_secret\n";
        return cfg;
    }
    auto trim = [](std::string& s) {
        size_t a = s.find_first_not_of(" \t\r\n");
        s = (a == std::string::npos) ? "" : s.substr(a, s.find_last_not_of(" \t\r\n") - a + 1);
    };
    for (std::string line; std::getline(f, line); ) {
        auto pos = line.find('=');
        if (pos == std::string::npos || line[0] == '#') continue;
        std::string k = line.substr(0, pos), v = line.substr(pos + 1);
        trim(k); trim(v);
        if (k == "room") cfg.room = v;
        else if (k == "local_port") cfg.local_port = safeStoi(v, cfg.local_port);
        else if (k == "bitrate") cfg.bitrate = safeStoi(v, cfg.bitrate);
        else if (k == "jitter_target") cfg.jitter_target = safeStoi(v, cfg.jitter_target);
        else if (k == "peer_ip") cfg.peer_ip = v;
        else if (k == "peer_port") cfg.peer_port = safeStoi(v, 0);
        else if (k == "stun_enable") cfg.stun_enable = safeStoi(v, 1) != 0;
        else if (k == "stun_host" && !v.empty()) cfg.stun_host = v;
        else if (k == "stun_port") cfg.stun_port = safeStoi(v, cfg.stun_port);
        else if (k == "denoise") cfg.denoise = safeStoi(v, 1) != 0;
        else if (k == "noise_suppress") cfg.noise_suppress = safeStoi(v, cfg.noise_suppress);
        else if (k == "agc") cfg.agc = safeStoi(v, 1) != 0;
        else if (k == "start_muted") cfg.start_muted = safeStoi(v, 0) != 0;
        else if (k == "start_deafened") cfg.start_deafened = safeStoi(v, 0) != 0;
        else if (k == "encrypt") cfg.encrypt = safeStoi(v, 0) != 0;
        else if (k == "secret_key" && !v.empty()) cfg.secret_key = v;
    }
    cfg.local_port = std::clamp(cfg.local_port, 1, 65535);
    cfg.bitrate = std::clamp(cfg.bitrate, 6000, 510000);
    cfg.jitter_target = std::clamp(cfg.jitter_target, 1, (int)JITTER_MAX);
    cfg.noise_suppress = std::clamp(cfg.noise_suppress, -60, 0);
    return cfg;
}

class StreamCipher {
    std::array<uint32_t, 8> key_{};
    static uint32_t rotl(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }
    static void qr(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) {
        a += b; d = rotl(d ^ a, 16); c += d; b = rotl(b ^ c, 12);
        a += b; d = rotl(d ^ a, 8);  c += d; b = rotl(b ^ c, 7);
    }
public:
    explicit StreamCipher(const std::string& pass) {
        for (size_t i = 0; i < 8; ++i) {
            uint32_t h = 2166136261u ^ uint32_t(i * 0x9e3779b9u);
            for (unsigned char c : pass) h = (h ^ c) * 16777619u;
            key_[i] = h;
        }
    }
    void xorPayload(uint8_t* data, size_t len, uint16_t seq) const {
        static constexpr uint8_t idx[8][4] = {{0,4,8,12},{1,5,9,13},{2,6,10,14},{3,7,11,15},{0,5,10,15},{1,6,11,12},{2,7,8,13},{3,4,9,14}};
        uint32_t st[16] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574, key_[0], key_[1], key_[2], key_[3],
                           key_[4], key_[5], key_[6], key_[7], 0, seq, 0x12345678u, 0x9abcdef0u};
        for (size_t off = 0; off < len; off += 64, st[12]++) {
            uint32_t x[16]; std::memcpy(x, st, sizeof(x));
            for (int r = 0; r < 10; ++r)
                for (auto& q : idx) qr(x[q[0]], x[q[1]], x[q[2]], x[q[3]]);
            uint8_t blk[64];
            for (int i = 0; i < 16; ++i) { uint32_t w = x[i] + st[i]; std::memcpy(blk + i * 4, &w, 4); }
            for (size_t i = 0, n = std::min<size_t>(64, len - off); i < n; ++i) data[off + i] ^= blk[i];
        }
    }
    std::string encryptHex(const std::string& plain, uint16_t salt) const {
        std::vector<uint8_t> buf(2 + plain.size());
        buf[0] = uint8_t(salt >> 8); buf[1] = uint8_t(salt & 0xFF);
        std::memcpy(buf.data() + 2, plain.data(), plain.size());
        xorPayload(buf.data() + 2, plain.size(), salt);
        static constexpr char hex[] = "0123456789abcdef";
        std::string out; out.reserve(buf.size() * 2);
        for (uint8_t b : buf) { out.push_back(hex[b >> 4]); out.push_back(hex[b & 0xF]); }
        return out;
    }
    std::string decryptHex(const std::string& h) const {
        if (h.size() < 6 || h.size() % 2 != 0) return "";
        std::vector<uint8_t> buf(h.size() / 2);
        for (size_t i = 0; i < buf.size(); ++i) {
            auto nib = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            int hi = nib(h[i * 2]), lo = nib(h[i * 2 + 1]);
            if (hi < 0 || lo < 0) return "";
            buf[i] = uint8_t((hi << 4) | lo);
        }
        uint16_t salt = (uint16_t(buf[0]) << 8) | buf[1];
        xorPayload(buf.data() + 2, buf.size() - 2, salt);
        return std::string(reinterpret_cast<char*>(buf.data() + 2), buf.size() - 2);
    }
};

std::string httpReq(const std::string& host, const std::string& req) {
    addrinfo hints{0, AF_INET, SOCK_STREAM}, *res = nullptr;
    if (getaddrinfo(host.c_str(), "80", &hints, &res) != 0 || !res) return "";
    socket_t s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) { freeaddrinfo(res); return ""; }
#ifdef _WIN32
    DWORD tv = 3000;
#else
    timeval tv{3, 0};
#endif
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tv, sizeof(tv));

    std::string resp;
    if (connect(s, res->ai_addr, int(res->ai_addrlen)) == 0) {
        send(s, req.data(), int(req.size()), 0);
        char buf[1024];
        for (int n; (n = recv(s, buf, sizeof(buf), 0)) > 0; ) resp.append(buf, n);
    }
    CLOSE_SOCKET(s);
    freeaddrinfo(res);
    auto body = resp.find("\r\n\r\n");
    return body == std::string::npos ? "" : resp.substr(body + 4);
}

// Зашифрованный обмен IP:Port через комнату ntfy.sh
bool exchangeEndpoints(const std::string& room, const StreamCipher& cipher, const std::string& my_ip, int my_port, std::string& peer_ip, int& peer_port) {
    std::random_device rd;
    uint32_t my_id = rd();
    std::string topic = "p2pvoice_" + room;
    std::string plain_msg = std::to_string(my_id) + "|" + my_ip + "|" + std::to_string(my_port);
    std::string enc_msg = cipher.encryptHex(plain_msg, uint16_t(rd()));

    std::string post = "POST /" + topic + " HTTP/1.1\r\nHost: ntfy.sh\r\nContent-Length: " +
                       std::to_string(enc_msg.size()) + "\r\nConnection: close\r\n\r\n" + enc_msg;
    std::string get = "GET /" + topic + "/raw?poll=1&since=30s HTTP/1.1\r\nHost: ntfy.sh\r\nConnection: close\r\n\r\n";

    std::cout << "[Signal] Waiting for peer in encrypted room '" << room << "' (Ctrl+C to cancel)...\n";
    for (int attempt = 0; attempt < 45 && !g_sigint.load(std::memory_order_relaxed); ++attempt) {
        if (attempt % 2 == 0) httpReq("ntfy.sh", post);
        std::string body = httpReq("ntfy.sh", get);

        std::istringstream iss(body);
        std::string raw_line, found_ip;
        int found_port = 0;
        while (std::getline(iss, raw_line)) {
            if (!raw_line.empty() && raw_line.back() == '\r') raw_line.pop_back();
            std::string line = cipher.decryptHex(raw_line);
            auto p1 = line.find('|'), p2 = (p1 == std::string::npos) ? std::string::npos : line.find('|', p1 + 1);
            if (p2 == std::string::npos) continue;
            uint32_t id = 0;
            try { id = uint32_t(std::stoul(line.substr(0, p1))); } catch (...) { continue; }
            if (id != my_id) {
                found_ip = line.substr(p1 + 1, p2 - p1 - 1);
                found_port = safeStoi(line.substr(p2 + 1), 0);
            }
        }
        if (!found_ip.empty() && found_port > 0 && found_port <= 65535) {
            httpReq("ntfy.sh", post);
            peer_ip = found_ip;
            peer_port = found_port;
            return true;
        }
        std::this_thread::sleep_for(std::chrono::seconds(1));
    }
    return false;
}

bool stunQuery(socket_t sock, const std::string& host, int port, std::string& out_ip, int& out_port) {
    addrinfo hints{0, AF_INET, SOCK_DGRAM}, *res = nullptr;
    if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0 || !res) return false;
    uint8_t req[20]{0, 1}, buf[256];
    uint32_t magic = htonl(0x2112A442);
    std::memcpy(req + 4, &magic, 4);
    std::random_device rd;
    for (int i = 8; i < 20; ++i) req[i] = uint8_t(rd());

    bool ok = false;
    for (int retry = 0; retry < 4 && !ok; ++retry) {
        sendto(sock, (char*)req, 20, 0, res->ai_addr, int(res->ai_addrlen));
        for (int poll = 0; poll < 12 && !ok; ++poll) {
            sockaddr_in from{}; socklen_t flen = sizeof(from);
            int n = recvfrom(sock, (char*)buf, sizeof(buf), 0, (sockaddr*)&from, &flen);
            if (n < 20 || from.sin_addr.s_addr != ((sockaddr_in*)res->ai_addr)->sin_addr.s_addr ||
                buf[0] != 1 || buf[1] != 1 || std::memcmp(buf + 4, req + 4, 16) != 0) continue;
            for (int pos = 20; pos + 4 <= n; ) {
                uint16_t type = (buf[pos] << 8) | buf[pos + 1], len = (buf[pos + 2] << 8) | buf[pos + 3];
                pos += 4;
                if (pos + len > n) break;
                if ((type == 0x0020 || type == 0x0001) && len >= 8 && buf[pos + 1] == 1) {
                    uint16_t p = (buf[pos + 2] << 8) | buf[pos + 3];
                    uint32_t ip; std::memcpy(&ip, buf + pos + 4, 4);
                    if (type == 0x0020) { p ^= 0x2112; ip ^= magic; }
                    char ip_str[INET_ADDRSTRLEN]; inet_ntop(AF_INET, &ip, ip_str, sizeof(ip_str));
                    out_ip = ip_str; out_port = p; ok = true; break;
                }
                pos += (len + 3) & ~3;
            }
        }
    }
    freeaddrinfo(res);
    return ok;
}

template <size_t CAP> class RingBuffer {
    std::vector<float> buf_ = std::vector<float>(CAP * FRAMES, 0.f);
    std::atomic<size_t> w_{0}, r_{0};
public:
    bool push(const float* d) {
        size_t w = w_.load(std::memory_order_relaxed);
        if (w - r_.load(std::memory_order_acquire) >= CAP) return false;
        std::memcpy(&buf_[(w % CAP) * FRAMES], d, FRAME_BYTES);
        w_.store(w + 1, std::memory_order_release);
        return true;
    }
    bool pop(float* out) {
        size_t r = r_.load(std::memory_order_relaxed);
        if (w_.load(std::memory_order_acquire) - r == 0) return false;
        std::memcpy(out, &buf_[(r % CAP) * FRAMES], FRAME_BYTES);
        r_.store(r + 1, std::memory_order_release);
        return true;
    }
    size_t size() const { return w_.load(std::memory_order_acquire) - r_.load(std::memory_order_acquire); }
};

class JitterBuffer {
    RingBuffer<JITTER_MAX> ring_;
    bool buffering_ = true;
    size_t target_;
public:
    explicit JitterBuffer(size_t t) : target_(std::clamp(t, size_t{1}, JITTER_MAX)) {}
    void push(const float* d) { ring_.push(d); }
    void pop(float* out, bool deaf) {
        size_t avail = ring_.size();
        if (avail == 0 || (buffering_ && avail < target_)) {
            if (!avail) buffering_ = true;
            std::memset(out, 0, FRAME_BYTES);
            return;
        }
        buffering_ = false;
        if (!ring_.pop(out) || deaf) std::memset(out, 0, FRAME_BYTES);
    }
    size_t size() const { return ring_.size(); }
};

struct Context {
    socket_t sock = INVALID_SOCKET;
    sockaddr_in peer{};
    OpusEncoder* enc = nullptr;
    OpusDecoder* dec = nullptr;
    SpeexPreprocessState* spx = nullptr;
    StreamCipher cipher;
    std::atomic<bool> muted{false}, deafened{false}, denoise_on{true}, running{true}, loopback{false}, encrypt_on{false};
    std::atomic<int> last_rtt_ms{-1};
    std::atomic<float> mic_rms{0.f}, spk_rms{0.f};
    JitterBuffer rx_jitter;
    RingBuffer<TX_RING_MAX> tx_ring;
    Context(size_t jt, const std::string& key) : cipher(key), rx_jitter(jt) {}
};

uint64_t nowMicros() {
    return std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

void sendPing(Context* ctx) {
    if (ctx->sock == INVALID_SOCKET) return;
    uint8_t pkt[9]{PKT_PING};
    uint64_t ts = nowMicros();
    std::memcpy(pkt + 1, &ts, 8);
    sendto(ctx->sock, (char*)pkt, 9, 0, (sockaddr*)&ctx->peer, sizeof(ctx->peer));
}

float calcRms(const float* b) {
    double s = 0;
    for (int i = 0; i < FRAMES; ++i) s += double(b[i]) * b[i];
    return float(std::sqrt(s / FRAMES));
}

static int audioCb(const void* in, void* out, unsigned long, const PaStreamCallbackTimeInfo*, PaStreamCallbackFlags, void* data) {
    auto* ctx = (Context*)data;
    if (in) {
        ctx->mic_rms.store(calcRms((const float*)in), std::memory_order_relaxed);
        if (!ctx->muted.load(std::memory_order_relaxed)) ctx->tx_ring.push((const float*)in);
    }
    if (out) {
        ctx->rx_jitter.pop((float*)out, ctx->deafened.load(std::memory_order_relaxed));
        ctx->spk_rms.store(calcRms((const float*)out), std::memory_order_relaxed);
    }
    return paContinue;
}

void txThread(Context* ctx) {
    float raw[FRAMES], proc[FRAMES]; int16_t spx[FRAMES]; uint8_t pkt[MAX_PKT]{PKT_AUDIO}; uint16_t tx_seq = 0;
    while (ctx->running.load(std::memory_order_relaxed)) {
        if (!ctx->tx_ring.pop(raw)) { std::this_thread::sleep_for(std::chrono::milliseconds(2)); continue; }
        const float* src = raw;
        if (ctx->spx && ctx->denoise_on.load(std::memory_order_relaxed)) {
            for (int i = 0; i < FRAMES; ++i) spx[i] = int16_t(std::clamp(raw[i] * 32767.f, -32768.f, 32767.f));
            speex_preprocess_run(ctx->spx, spx);
            for (int i = 0; i < FRAMES; ++i) proc[i] = spx[i] / 32768.f;
            src = proc;
        }
        if (ctx->loopback.load(std::memory_order_relaxed)) { ctx->rx_jitter.push(src); continue; }

        uint16_t seq = tx_seq++, seq_net = htons(seq);
        std::memcpy(pkt + 1, &seq_net, 2);
        int len = opus_encode_float(ctx->enc, src, FRAMES, pkt + 3, MAX_PKT - 3);
        if (len > 0) {
            if (ctx->encrypt_on.load(std::memory_order_relaxed)) ctx->cipher.xorPayload(pkt + 3, len, seq);
            sendto(ctx->sock, (char*)pkt, len + 3, 0, (sockaddr*)&ctx->peer, sizeof(ctx->peer));
        }
    }
}

void rxThread(Context* ctx) {
    uint8_t pkt[MAX_PKT]; float pcm[FRAMES]; bool first = true; uint16_t exp_seq = 0; int idle = 0, ping = 0;
    while (ctx->running.load(std::memory_order_relaxed)) {
        sockaddr_in sender{}; socklen_t slen = sizeof(sender);
        int res = recvfrom(ctx->sock, (char*)pkt, MAX_PKT, 0, (sockaddr*)&sender, &slen);
        if (res <= 0) {
            if (++idle >= 50) { uint8_t ka = PKT_KEEPALIVE; sendto(ctx->sock, (char*)&ka, 1, 0, (sockaddr*)&ctx->peer, sizeof(ctx->peer)); idle = 0; }
            if (++ping >= 100) { sendPing(ctx); ping = 0; }
            continue;
        }
        if (sender.sin_addr.s_addr != ctx->peer.sin_addr.s_addr || sender.sin_port != ctx->peer.sin_port) continue;
        idle = 0;

        if (pkt[0] == PKT_PING && res == 9) { pkt[0] = PKT_PONG; sendto(ctx->sock, (char*)pkt, 9, 0, (sockaddr*)&ctx->peer, sizeof(ctx->peer)); continue; }
        if (pkt[0] == PKT_PONG && res == 9) {
            uint64_t ts, now = nowMicros(); std::memcpy(&ts, pkt + 1, 8);
            if (now >= ts) ctx->last_rtt_ms.store(int((now - ts) / 1000), std::memory_order_relaxed);
            continue;
        }
        if (pkt[0] != PKT_AUDIO || res <= 3 || ctx->loopback.load(std::memory_order_relaxed)) continue;

        uint16_t seq; std::memcpy(&seq, pkt + 1, 2); seq = ntohs(seq);
        uint8_t* payload = pkt + 3; int plen = res - 3;
        if (ctx->encrypt_on.load(std::memory_order_relaxed)) ctx->cipher.xorPayload(payload, plen, seq);

        int16_t diff = first ? 0 : int16_t(seq - exp_seq);
        if (first || diff > 50) { exp_seq = seq; diff = 0; first = false; }
        if (diff < 0) continue;

        if (diff > 0) {
            for (int i = 0, plc = std::min<int>(diff, 5) - 1; i < plc; ++i)
                if (opus_decode_float(ctx->dec, nullptr, 0, pcm, FRAMES, 0) == FRAMES) ctx->rx_jitter.push(pcm);
            if (opus_decode_float(ctx->dec, payload, plen, pcm, FRAMES, 1) == FRAMES) ctx->rx_jitter.push(pcm);
        }
        exp_seq = seq + 1;
        if (opus_decode_float(ctx->dec, payload, plen, pcm, FRAMES, 0) == FRAMES) ctx->rx_jitter.push(pcm);
    }
}

struct Guard {
    Context& ctx; PaStream*& stream; bool pa = false;
#ifndef _WIN32
    termios oldt{}; bool tty = false;
#endif
    ~Guard() {
#ifndef _WIN32
        if (tty) tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
#endif
        if (stream) { Pa_StopStream(stream); Pa_CloseStream(stream); }
        if (pa) Pa_Terminate();
        if (ctx.spx) speex_preprocess_state_destroy(ctx.spx);
        if (ctx.enc) opus_encoder_destroy(ctx.enc);
        if (ctx.dec) opus_decoder_destroy(ctx.dec);
        if (ctx.sock != INVALID_SOCKET) CLOSE_SOCKET(ctx.sock);
#ifdef _WIN32
        WSACleanup();
#endif
    }
};

char pollKey() {
#ifdef _WIN32
    return _kbhit() ? char(_getch()) : 0;
#else
    fd_set fds; FD_ZERO(&fds); FD_SET(STDIN_FILENO, &fds); timeval tv{0, 50000};
    char c = 0; return (select(STDIN_FILENO + 1, &fds, nullptr, nullptr, &tv) > 0 && read(STDIN_FILENO, &c, 1) > 0) ? c : 0;
#endif
}

std::string levelBar(float rms) {
    int b = std::clamp(int(rms * 60.f), 0, 10);
    return "[" + std::string(b, '#') + std::string(10 - b, '-') + "]";
}

void runAudioTest(Context& ctx, PaStream* stream) {
    std::cout << "\n=== ПРОВЕРКА МИКРОФОНА И ДИНАМИКОВ ===\nГоворите в микрофон. Нажмите любую клавишу для выхода...\n";
    ctx.loopback.store(true); Pa_StartStream(stream);
    std::thread test_tx(txThread, &ctx);
    while (!g_sigint.load(std::memory_order_relaxed) && !pollKey()) {
        std::cout << "\rMic: " << levelBar(ctx.mic_rms.load()) << " | Spk: " << levelBar(ctx.spk_rms.load()) << std::flush;
        SLEEP_MS(50);
    }
    std::cout << "\nТест завершён.\n\n";
    ctx.running.store(false); test_tx.join(); Pa_StopStream(stream);
    ctx.loopback.store(false); ctx.running.store(true);
}

int main(int argc, char* argv[]) {
    std::signal(SIGINT, sigHandler);
    Config cfg = loadConfig();
#ifdef _WIN32
    WSADATA wsa; if (WSAStartup(MAKEWORD(2, 2), &wsa)) return 1;
#endif
    Context ctx(cfg.jitter_target, cfg.secret_key);
    ctx.denoise_on = cfg.denoise; ctx.muted = cfg.start_muted; ctx.deafened = cfg.start_deafened; ctx.encrypt_on = cfg.encrypt;
    PaStream* stream = nullptr; Guard g{ctx, stream};

    int err = 0;
    ctx.enc = opus_encoder_create(SAMPLE_RATE, 1, OPUS_APPLICATION_VOIP, &err);
    ctx.dec = opus_decoder_create(SAMPLE_RATE, 1, &err);
    if (!ctx.enc || !ctx.dec) return std::cerr << "Opus init error\n", 1;
    opus_encoder_ctl(ctx.enc, OPUS_SET_BITRATE(cfg.bitrate));
    opus_encoder_ctl(ctx.enc, OPUS_SET_INBAND_FEC(1));
    opus_encoder_ctl(ctx.enc, OPUS_SET_PACKET_LOSS_PERC(10));
    opus_encoder_ctl(ctx.enc, OPUS_SET_DTX(1));

    ctx.spx = speex_preprocess_state_init(FRAMES, SAMPLE_RATE);
    int spx_dn = 1, spx_agc = cfg.agc;
    speex_preprocess_ctl(ctx.spx, SPEEX_PREPROCESS_SET_DENOISE, &spx_dn);
    speex_preprocess_ctl(ctx.spx, SPEEX_PREPROCESS_SET_NOISE_SUPPRESS, &cfg.noise_suppress);
    speex_preprocess_ctl(ctx.spx, SPEEX_PREPROCESS_SET_AGC, &spx_agc);

#ifndef _WIN32
    int saved_err = dup(STDERR_FILENO);
    FILE* null_err = (saved_err != -1) ? freopen("/dev/null", "w", stderr) : nullptr;
#endif
    PaError pa_err = Pa_Initialize();
#ifndef _WIN32
    if (saved_err != -1) { if (null_err) { fflush(stderr); dup2(saved_err, STDERR_FILENO); } close(saved_err); }
#endif
    if (pa_err != paNoError) return std::cerr << "PortAudio error\n", 1;
    g.pa = true;

    PaDeviceIndex inD = Pa_GetDefaultInputDevice(), outD = Pa_GetDefaultOutputDevice();
    if (inD == paNoDevice || outD == paNoDevice) return std::cerr << "No audio devices\n", 1;
    std::cout << "[Audio] Mic: " << Pa_GetDeviceInfo(inD)->name << "\n[Audio] Spk: " << Pa_GetDeviceInfo(outD)->name << "\n";

    PaStreamParameters inP{inD, 1, paFloat32, Pa_GetDeviceInfo(inD)->defaultLowInputLatency, nullptr},
                       outP{outD, 1, paFloat32, Pa_GetDeviceInfo(outD)->defaultLowOutputLatency, nullptr};
    if (Pa_OpenStream(&stream, &inP, &outP, SAMPLE_RATE, FRAMES, paClipOff, audioCb, &ctx) != paNoError)
        return std::cerr << "Stream open error\n", 1;

    if (argc >= 2 && std::string(argv[1]) == "--test") {
        runAudioTest(ctx, stream);
        if (g_sigint.load()) return 0;
    }

    if ((ctx.sock = socket(AF_INET, SOCK_DGRAM, 0)) == INVALID_SOCKET) return 1;
#ifdef _WIN32
    DWORD tv = 20;
#else
    timeval tv{0, 20000};
#endif
    setsockopt(ctx.sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof(tv));

    sockaddr_in local{AF_INET, htons(cfg.local_port), {INADDR_ANY}};
    if (bind(ctx.sock, (sockaddr*)&local, sizeof(local)) < 0) return std::cerr << "Port " << cfg.local_port << " busy!\n", 1;

    std::string pub_ip = "127.0.0.1";
    int pub_port = cfg.local_port;
    if (cfg.stun_enable) {
        std::cout << "[STUN] Querying " << cfg.stun_host << ":" << cfg.stun_port << "...\n";
        if (stunQuery(ctx.sock, cfg.stun_host, cfg.stun_port, pub_ip, pub_port))
            std::cout << "[STUN] Your public endpoint: " << pub_ip << ":" << pub_port << "\n";
        else std::cout << "[STUN] Failed! Using local port: " << cfg.local_port << "\n";
    } else std::cout << "[STUN] Disabled in config. Local port: " << cfg.local_port << "\n";

    std::string room = (argc == 2 && std::string(argv[1]) != "--test") ? argv[1] : cfg.room;
    std::string peer_ip = (argc >= 3 && std::string(argv[1]) != "--test") ? argv[1] : cfg.peer_ip;
    int peer_port = (argc >= 3 && std::string(argv[1]) != "--test") ? safeStoi(argv[2], 0) : cfg.peer_port;

    if (!room.empty() && peer_ip.empty()) {
        if (!exchangeEndpoints(room, ctx.cipher, pub_ip, pub_port, peer_ip, peer_port))
            return std::cerr << "[Signal] Timeout or cancelled.\n", 1;
    } else {
        if (peer_ip.empty()) { std::cout << "Enter peer IP: "; std::cin >> peer_ip; }
        if (peer_port <= 0 || peer_port > 65535) { std::cout << "Enter peer Port: "; std::cin >> peer_port; }
    }

    ctx.peer = {AF_INET, htons(peer_port)};
    if (inet_pton(AF_INET, peer_ip.c_str(), &ctx.peer.sin_addr) <= 0) return std::cerr << "Invalid peer IP\n", 1;

#ifndef _WIN32
    if (tcgetattr(STDIN_FILENO, &g.oldt) == 0) {
        termios newt = g.oldt; newt.c_lflag &= ~(ICANON | ECHO);
        if (tcsetattr(STDIN_FILENO, TCSANOW, &newt) == 0) g.tty = true;
    }
#endif

    for (int i = 0; i < 5; ++i) {
        uint8_t punch = PKT_KEEPALIVE;
        sendto(ctx.sock, (char*)&punch, 1, 0, (sockaddr*)&ctx.peer, sizeof(ctx.peer));
    }
    sendPing(&ctx);
    if (Pa_StartStream(stream) != paNoError) return std::cerr << "Stream start error\n", 1;

    std::thread net_rx(rxThread, &ctx), net_tx(txThread, &ctx);
    std::cout << "Connected to " << peer_ip << ":" << peer_port << " | Encrypt: " << (ctx.encrypt_on ? "ON" : "OFF")
              << "\nKeys: [m] Mute | [d] Deafen | [n] Denoise | [t] Audio Test | [p] Ping | [e] Encrypt | [s] Status | [q] Quit\n";

    while (!g_sigint.load(std::memory_order_relaxed)) {
        char ch = static_cast<char>(std::tolower(static_cast<unsigned char>(pollKey())));
        if (!ch) { SLEEP_MS(50); continue; }
        if (ch == 'q') break;
        if (ch == 'm') std::cout << ((ctx.muted = !ctx.muted) ? "[MIC MUTED]\n" : "[MIC UNMUTED]\n");
        if (ch == 'd') std::cout << ((ctx.deafened = !ctx.deafened) ? "[PEER MUTED / DEAFENED]\n" : "[PEER UNMUTED]\n");
        if (ch == 'n') std::cout << ((ctx.denoise_on = !ctx.denoise_on) ? "[DENOISE ON]\n" : "[DENOISE OFF]\n");
        if (ch == 't') std::cout << ((ctx.loopback = !ctx.loopback) ? "[AUDIO TEST ON - HEARING YOURSELF]\n" : "[AUDIO TEST OFF]\n");
        if (ch == 'e') std::cout << ((ctx.encrypt_on = !ctx.encrypt_on) ? "[ENCRYPTION ON]\n" : "[ENCRYPTION OFF]\n");
        if (ch == 'p') {
            sendPing(&ctx); int rtt = ctx.last_rtt_ms.load();
            std::cout << "[PING] Last RTT: " << (rtt >= 0 ? std::to_string(rtt) + " ms" : "waiting...") << "\n";
        }
        if (ch == 's') {
            int rtt = ctx.last_rtt_ms.load();
            std::cout << "Ping: " << (rtt >= 0 ? std::to_string(rtt) + "ms" : "n/a")
                      << " | Mic: " << levelBar(ctx.mic_rms.load()) << " | Spk: " << levelBar(ctx.spk_rms.load())
                      << " | RX: " << ctx.rx_jitter.size() << "/" << JITTER_MAX
                      << " | Enc: " << (ctx.encrypt_on ? "ON" : "OFF") << "\n";
        }
    }
    ctx.running.store(false);
    net_tx.join(); net_rx.join();
    return 0;
}
