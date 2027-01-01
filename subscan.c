#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

#define VERSION "1.0.0"

#define MAX_DOMAIN_LEN   253
#define MAX_LABEL_LEN    63
#define MAX_IPS          8
#define MAX_RESOLVERS    16
#define MAX_WILDCARD_IPS 16
#define MAX_CONCURRENCY  2048
#define DNS_BUF_SIZE     1500
#define DNS_TYPE_A       1
#define DNS_TYPE_CNAME   5
#define DNS_CLASS_IN     1

static volatile sig_atomic_t g_stop = 0;

static void handle_sigint(int sig) {
    (void)sig;
    g_stop = 1;
}

/* ---------- ANSI Colors ---------- */
typedef struct {
    const char *reset;
    const char *bold;
    const char *dim;
    const char *green;
    const char *cyan;
    const char *yellow;
    const char *red;
    const char *blue;
    const char *magenta;
} Colors;

static Colors C;

static void init_colors(bool enabled) {
    if (enabled) {
        C.reset   = "\033[0m";
        C.bold    = "\033[1m";
        C.dim     = "\033[2m";
        C.green   = "\033[32m";
        C.cyan    = "\033[36m";
        C.yellow  = "\033[33m";
        C.red     = "\033[31m";
        C.blue    = "\033[34m";
        C.magenta = "\033[35m";
    } else {
        C.reset = C.bold = C.dim = C.green = C.cyan =
            C.yellow = C.red = C.blue = C.magenta = "";
    }
}

/* ---------- Time Helper ---------- */
static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
}

/* ---------- Built-in High-Value Wordlist ---------- */
static const char *BUILTIN_WORDS[] = {
    "www", "mail", "webmail", "smtp", "pop", "pop3", "imap", "ftp", "sftp",
    "ssh", "vpn", "remote", "gateway", "gw", "proxy", "firewall", "fw", "dns",
    "ns", "ns1", "ns2", "ns3", "ns4", "mx", "mx1", "mx2", "autodiscover",
    "autoconfig", "cpanel", "whm", "webdisk", "plesk", "directadmin", "panel",
    "admin", "administrator", "root", "manage", "manager", "management",
    "console", "dashboard", "portal", "login", "signin", "signup", "register",
    "auth", "sso", "oauth", "openid", "iam", "id", "identity", "accounts",
    "account", "user", "users", "profile", "my", "me", "member", "members",
    "api", "api1", "api2", "api3", "rest", "graphql", "grpc", "ws", "wss",
    "socket", "gateway-api", "apigateway", "apis", "v1", "v2", "v3", "beta-api",
    "dev-api", "staging-api", "prod-api", "internal-api", "public-api",
    "app", "apps", "mobile", "m", "wap", "ios", "android", "web", "webapp",
    "site", "sites", "home", "main", "new", "old", "legacy", "classic",
    "v", "version", "alpha", "beta", "gamma", "preview", "demo", "sandbox",
    "trial", "play", "playground", "try", "lab", "labs", "exp", "experimental",
    "dev", "develop", "developer", "developers", "devs", "development",
    "stage", "staging", "stg", "preprod", "pre-prod", "uat", "sit", "qa",
    "test", "testing", "tester", "tests", "tst", "build", "ci", "cd", "jenkins",
    "gitlab", "git", "github", "gitea", "bitbucket", "svn", "repo", "repos",
    "code", "sonar", "nexus", "artifactory", "registry", "docker", "harbor",
    "k8s", "kubernetes", "kube", "rancher", "helm", "argocd", "terraform",
    "ansible", "vault", "consul", "nomad", "etcd", "kafka", "rabbit", "mq",
    "queue", "redis", "memcache", "mongo", "mongodb", "mysql", "mariadb",
    "postgres", "postgresql", "pg", "pgadmin", "phpmyadmin", "db", "db1",
    "db2", "database", "sql", "elastic", "elasticsearch", "kibana", "logstash",
    "grafana", "prometheus", "alert", "alerts", "metrics", "monitor",
    "monitoring", "status", "uptime", "health", "ping", "trace", "jaeger",
    "sentry", "log", "logs", "logging", "siem", "splunk", "zabbix", "nagios",
    "cloud", "aws", "azure", "gcp", "s3", "storage", "store", "bucket", "blob",
    "cdn", "cdn1", "cdn2", "edge", "cache", "fastly", "cf", "cloudflare",
    "akamai", "static", "static1", "static2", "assets", "asset", "media",
    "img", "images", "image", "pic", "pics", "photo", "photos", "video",
    "videos", "stream", "streaming", "live", "tv", "radio", "audio", "music",
    "file", "files", "upload", "uploads", "download", "downloads", "dl",
    "mirror", "mirrors", "dist", "release", "releases", "updates", "update",
    "patch", "pkg", "packages", "docs", "doc", "documentation", "wiki", "kb",
    "help", "helpdesk", "support", "ticket", "tickets", "zendesk", "freshdesk",
    "faq", "guide", "guides", "manual", "learn", "academy", "edu", "lms",
    "course", "courses", "training", "blog", "news", "press", "media-kit",
    "forum", "community", "discuss", "chat", "slack", "mattermost", "matrix",
    "rocket", "teams", "meet", "zoom", "video-call", "conf", "webinar",
    "events", "event", "calendar", "cal", "booking", "book", "reserve",
    "shop", "shopping", "mall", "market", "marketplace", "cart", "checkout",
    "pay", "payment", "payments", "billing", "invoice", "invoices", "pos",
    "erp", "crm", "hr", "hrm", "payroll", "finance", "accounting", "tax",
    "bank", "banking", "wallet", "trade", "trading", "exchange", "invest",
    "partner", "partners", "affiliate", "affiliates", "vendor", "vendors",
    "b2b", "b2c", "reseller", "sales", "marketing", "ads", "ad", "analytics",
    "track", "tracking", "stats", "stat", "report", "reports", "bi", "data",
    "bigdata", "warehouse", "etl", "ml", "ai", "model", "models", "llm",
    "search", "find", "discover", "explore", "map", "maps", "geo", "location",
    "jobs", "job", "career", "careers", "recruit", "talent", "about", "info",
    "contact", "feedback", "survey", "forms", "form", "link", "links", "go",
    "short", "url", "redirect", "r", "s", "t", "share", "drive", "box",
    "owncloud", "nextcloud", "office", "sharepoint", "owa",
    "citrix", "rdp", "vdi", "vnc", "bastion", "jump", "jumpbox", "internal",
    "intranet", "corp", "corporate", "hq", "office1", "extranet", "private",
    "priv", "secure", "sec", "security", "ssl", "tls", "cert", "certs",
    "crl", "ocsp", "waf", "ddos", "dmz", "nat", "router", "switch", "iot",
    "device", "devices", "sensor", "sensors", "mqtt", "edge1", "node", "node1",
    "node2", "host", "host1", "server", "server1", "server2", "srv", "srv1",
    "srv2", "web1", "web2", "web3", "app1", "app2", "prod", "production",
    "live1", "backup", "bak", "dr", "failover", "cluster", "lb", "loadbalancer",
    "ingress", "vip", "us", "eu", "uk", "de", "fr", "nl", "sg", "jp", "in",
    "au", "ca", "br", "ap", "asia", "emea", "latam", "east", "west", "north",
    "south", "central", "en", "es", "hi", "zh", "ar", "pt", "ru", "ko", "it"
};

/* ---------- Case-insensitive FNV-1a Hash ---------- */
static uint64_t hash_str_ci(const char *s) {
    uint64_t h = 14695981039346656037ULL;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h ^= (uint64_t)tolower(*p);
        h *= 1099511628211ULL;
    }
    return h;
}

/* ---------- Open-Addressing Hash Set ---------- */
typedef struct {
    char **keys;
    size_t cap;
    size_t len;
} StrSet;

static bool strset_init(StrSet *set, size_t initial_cap) {
    size_t cap = 64;
    while (cap < initial_cap * 2) cap <<= 1;
    set->keys = calloc(cap, sizeof(char *));
    if (!set->keys) return false;
    set->cap = cap;
    set->len = 0;
    return true;
}

static void strset_free(StrSet *set) {
    if (!set->keys) return;
    for (size_t i = 0; i < set->cap; i++) free(set->keys[i]);
    free(set->keys);
    set->keys = NULL;
    set->cap = 0;
    set->len = 0;
}

static bool strset_grow(StrSet *set) {
    size_t new_cap = set->cap << 1;
    char **nk = calloc(new_cap, sizeof(char *));
    if (!nk) return false;
    size_t mask = new_cap - 1;
    for (size_t i = 0; i < set->cap; i++) {
        if (!set->keys[i]) continue;
        size_t idx = (size_t)hash_str_ci(set->keys[i]) & mask;
        while (nk[idx]) idx = (idx + 1) & mask;
        nk[idx] = set->keys[i];
    }
    free(set->keys);
    set->keys = nk;
    set->cap = new_cap;
    return true;
}

/* Returns true if inserted (new), false if already present or OOM */
static bool strset_insert(StrSet *set, const char *s) {
    if (set->len * 10 >= set->cap * 7) {
        if (!strset_grow(set)) return false;
    }
    size_t mask = set->cap - 1;
    size_t idx = (size_t)hash_str_ci(s) & mask;
    while (set->keys[idx]) {
        if (strcasecmp(set->keys[idx], s) == 0) return false;
        idx = (idx + 1) & mask;
    }
    set->keys[idx] = strdup(s);
    if (!set->keys[idx]) return false;
    set->len++;
    return true;
}

/* ---------- Word List ---------- */
typedef struct {
    char **items;
    size_t len;
    size_t cap;
} StrVec;

static void strvec_init(StrVec *v) {
    v->items = NULL;
    v->len = 0;
    v->cap = 0;
}

static bool strvec_push(StrVec *v, const char *s) {
    if (v->len == v->cap) {
        size_t nc = v->cap ? v->cap * 2 : 512;
        char **ni = realloc(v->items, nc * sizeof(char *));
        if (!ni) return false;
        v->items = ni;
        v->cap = nc;
    }
    v->items[v->len] = strdup(s);
    if (!v->items[v->len]) return false;
    v->len++;
    return true;
}

static void strvec_free(StrVec *v) {
    for (size_t i = 0; i < v->len; i++) free(v->items[i]);
    free(v->items);
    v->items = NULL;
    v->len = v->cap = 0;
}

/* ---------- Found Record ---------- */
typedef struct {
    char fqdn[MAX_DOMAIN_LEN + 1];
    uint32_t ips[MAX_IPS];
    int ip_count;
    char cname[MAX_DOMAIN_LEN + 1];
    bool is_dangling_cname;
    /* Probe fields */
    bool probed;
    bool alive;
    bool is_https;
    int http_status;
    char tls_ver[20];
    char alpn[16];
    char server[64];
    uint32_t latency_ms;
} FoundRec;

typedef struct {
    FoundRec *items;
    size_t len;
    size_t cap;
} FoundVec;

static void foundvec_init(FoundVec *v) {
    v->items = NULL;
    v->len = 0;
    v->cap = 0;
}

static FoundRec *foundvec_push(FoundVec *v, const FoundRec *r) {
    if (v->len == v->cap) {
        size_t nc = v->cap ? v->cap * 2 : 64;
        FoundRec *ni = realloc(v->items, nc * sizeof(FoundRec));
        if (!ni) return NULL;
        v->items = ni;
        v->cap = nc;
    }
    v->items[v->len] = *r;
    return &v->items[v->len++];
}

static void foundvec_free(FoundVec *v) {
    free(v->items);
    v->items = NULL;
    v->len = v->cap = 0;
}

/* ---------- String / Domain Helpers ---------- */
static void trim_inplace(char *s) {
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) s[--len] = '\0';
    size_t start = 0;
    while (s[start] && isspace((unsigned char)s[start])) start++;
    if (start > 0) memmove(s, s + start, len - start + 1);
}

static bool normalize_domain(const char *raw, char *out, size_t out_len) {
    char tmp[512];
    strncpy(tmp, raw, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = '\0';
    trim_inplace(tmp);

    char *p = tmp;
    if (strncasecmp(p, "https://", 8) == 0) p += 8;
    else if (strncasecmp(p, "http://", 7) == 0) p += 7;
    if (strncmp(p, "*.", 2) == 0) p += 2;

    for (char *q = p; *q; q++) {
        if (*q == '/' || *q == '?' || *q == '#' || *q == ':') {
            *q = '\0';
            break;
        }
        *q = (char)tolower((unsigned char)*q);
    }

    size_t len = strlen(p);
    while (len > 0 && p[len - 1] == '.') p[--len] = '\0';
    if (len == 0 || len > MAX_DOMAIN_LEN || len >= out_len) return false;
    if (strchr(p, '.') == NULL) return false;
    if (p[0] == '.' || p[0] == '-') return false;

    size_t label_len = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)p[i];
        if (ch == '.') {
            if (label_len == 0 || label_len > MAX_LABEL_LEN) return false;
            label_len = 0;
        } else if (isalnum(ch) || ch == '-') {
            label_len++;
            if (label_len > MAX_LABEL_LEN) return false;
        } else {
            return false;
        }
    }
    if (label_len == 0) return false;

    memcpy(out, p, len + 1);
    return true;
}

static bool clean_label(const char *raw, const char *domain, char *out, size_t out_len) {
    char tmp[512];
    strncpy(tmp, raw, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = '\0';
    trim_inplace(tmp);
    if (tmp[0] == '\0' || tmp[0] == '#') return false;

    for (char *q = tmp; *q; q++) *q = (char)tolower((unsigned char)*q);
    size_t len = strlen(tmp);
    while (len > 0 && tmp[len - 1] == '.') tmp[--len] = '\0';
    if (len == 0) return false;

    /* Strip ".domain" suffix if user wordlist already contains FQDNs */
    size_t dlen = strlen(domain);
    if (len > dlen + 1 && tmp[len - dlen - 1] == '.' &&
        strcmp(tmp + len - dlen, domain) == 0) {
        tmp[len - dlen - 1] = '\0';
        len -= dlen + 1;
    }

    if (len == 0 || len >= out_len) return false;
    if (len + 1 + dlen > MAX_DOMAIN_LEN) return false;
    if (tmp[0] == '.' || tmp[0] == '-' || tmp[len - 1] == '-') return false;

    size_t seg = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)tmp[i];
        if (ch == '.') {
            if (seg == 0 || seg > MAX_LABEL_LEN || tmp[i - 1] == '-') return false;
            seg = 0;
        } else if (isalnum(ch) || ch == '_' || ch == '-') {
            seg++;
            if (seg > MAX_LABEL_LEN) return false;
        } else {
            return false;
        }
    }
    if (seg == 0) return false;
    memcpy(out, tmp, len + 1);
    return true;
}

static bool load_wordlist(const char *path, const char *domain, StrVec *out) {
    StrSet seen;
    size_t est = path ? 4096 : (sizeof(BUILTIN_WORDS) / sizeof(BUILTIN_WORDS[0]));
    if (!strset_init(&seen, est)) return false;

    char label[MAX_DOMAIN_LEN + 1];
    if (!path) {
        size_t n = sizeof(BUILTIN_WORDS) / sizeof(BUILTIN_WORDS[0]);
        for (size_t i = 0; i < n; i++) {
            if (clean_label(BUILTIN_WORDS[i], domain, label, sizeof(label)) &&
                strset_insert(&seen, label)) {
                strvec_push(out, label);
            }
        }
        strset_free(&seen);
        return out->len > 0;
    }

    FILE *fp = fopen(path, "r");
    if (!fp) {
        strset_free(&seen);
        return false;
    }
    char line[1024];
    while (fgets(line, sizeof(line), fp)) {
        if (clean_label(line, domain, label, sizeof(label)) &&
            strset_insert(&seen, label)) {
            if (!strvec_push(out, label)) break;
        }
    }
    fclose(fp);
    strset_free(&seen);
    return true;
}

/* ---------- DNS Packet Builder & Safe Parser ---------- */
static int dns_build_query(uint8_t *buf, size_t buf_len, uint16_t txid,
                           const char *qname, uint16_t qtype) {
    if (buf_len < 12 + 5) return -1;
    memset(buf, 0, 12);
    buf[0] = (uint8_t)(txid >> 8);
    buf[1] = (uint8_t)(txid & 0xFF);
    buf[2] = 0x01; /* RD = 1 */
    buf[5] = 0x01; /* QDCOUNT = 1 */

    size_t pos = 12;
    const char *p = qname;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t llen = dot ? (size_t)(dot - p) : strlen(p);
        if (llen == 0 || llen > MAX_LABEL_LEN || pos + 1 + llen + 5 > buf_len) {
            return -1;
        }
        buf[pos++] = (uint8_t)llen;
        memcpy(buf + pos, p, llen);
        pos += llen;
        if (!dot) break;
        p = dot + 1;
    }
    buf[pos++] = 0x00;
    buf[pos++] = (uint8_t)(qtype >> 8);
    buf[pos++] = (uint8_t)(qtype & 0xFF);
    buf[pos++] = 0x00;
    buf[pos++] = 0x01; /* IN */
    return (int)pos;
}

static bool dns_skip_name(const uint8_t *pkt, size_t pkt_len, size_t *pos) {
    size_t p = *pos;
    int steps = 0;
    while (p < pkt_len && steps++ < 128) {
        uint8_t len = pkt[p];
        if (len == 0) {
            *pos = p + 1;
            return true;
        }
        if ((len & 0xC0) == 0xC0) {
            if (p + 1 >= pkt_len) return false;
            *pos = p + 2;
            return true;
        }
        if ((len & 0xC0) != 0) return false;
        p += 1 + len;
    }
    return false;
}

static bool dns_decode_name(const uint8_t *pkt, size_t pkt_len, size_t start,
                            char *out, size_t out_len, size_t *next_pos) {
    size_t p = start;
    size_t o = 0;
    bool jumped = false;
    int jumps = 0;

    while (p < pkt_len) {
        uint8_t len = pkt[p];
        if (len == 0) {
            if (!jumped && next_pos) *next_pos = p + 1;
            if (o < out_len) out[o] = '\0';
            return true;
        }
        if ((len & 0xC0) == 0xC0) {
            if (p + 1 >= pkt_len) return false;
            if (++jumps > 16) return false;
            if (!jumped && next_pos) *next_pos = p + 2;
            size_t offset = (size_t)(((len & 0x3F) << 8) | pkt[p + 1]);
            if (offset >= pkt_len) return false;
            p = offset;
            jumped = true;
            continue;
        }
        if ((len & 0xC0) != 0) return false;
        if (p + 1 + len > pkt_len) return false;
        if (o > 0) {
            if (o + 1 >= out_len) return false;
            out[o++] = '.';
        }
        if (o + len >= out_len) return false;
        for (uint8_t i = 0; i < len; i++) {
            out[o++] = (char)tolower((unsigned char)pkt[p + 1 + i]);
        }
        p += 1 + len;
    }
    return false;
}

static bool dns_parse_response(const uint8_t *pkt, size_t pkt_len,
                               uint16_t *txid, uint8_t *rcode,
                               char *qname, size_t qname_len,
                               uint32_t *ips, int *ip_count, int max_ips,
                               char *cname, size_t cname_len) {
    if (pkt_len < 12) return false;
    if ((pkt[2] & 0x80) == 0) return false; /* QR must be 1 (response) */

    *txid = (uint16_t)((pkt[0] << 8) | pkt[1]);
    *rcode = (uint8_t)(pkt[3] & 0x0F);
    uint16_t qdcount = (uint16_t)((pkt[4] << 8) | pkt[5]);
    uint16_t ancount = (uint16_t)((pkt[6] << 8) | pkt[7]);
    *ip_count = 0;
    if (qname && qname_len > 0) qname[0] = '\0';
    if (cname && cname_len > 0) cname[0] = '\0';

    size_t pos = 12;
    for (uint16_t i = 0; i < qdcount; i++) {
        if (i == 0 && qname && qname_len > 0) {
            if (!dns_decode_name(pkt, pkt_len, pos, qname, qname_len, &pos)) return false;
        } else {
            if (!dns_skip_name(pkt, pkt_len, &pos)) return false;
        }
        if (pos + 4 > pkt_len) return false;
        pos += 4;
    }

    if (*rcode != 0) return true;

    for (uint16_t i = 0; i < ancount; i++) {
        if (!dns_skip_name(pkt, pkt_len, &pos)) break;
        if (pos + 10 > pkt_len) break;
        uint16_t rtype  = (uint16_t)((pkt[pos] << 8) | pkt[pos + 1]);
        uint16_t rclass = (uint16_t)((pkt[pos + 2] << 8) | pkt[pos + 3]);
        uint16_t rdlen  = (uint16_t)((pkt[pos + 8] << 8) | pkt[pos + 9]);
        pos += 10;
        if (pos + rdlen > pkt_len) break;

        if (rclass == DNS_CLASS_IN && rtype == DNS_TYPE_A && rdlen == 4) {
            if (*ip_count < max_ips) {
                uint32_t ip;
                memcpy(&ip, pkt + pos, 4);
                bool dup = false;
                for (int k = 0; k < *ip_count; k++) {
                    if (ips[k] == ip) { dup = true; break; }
                }
                if (!dup) ips[(*ip_count)++] = ip;
            }
        } else if (rclass == DNS_CLASS_IN && rtype == DNS_TYPE_CNAME) {
            if (cname && cname_len > 0 && cname[0] == '\0') {
                dns_decode_name(pkt, pkt_len, pos, cname, cname_len, NULL);
            }
        }
        pos += rdlen;
    }
    return true;
}

/* ---------- Resolver Pool ---------- */
typedef struct {
    char ip_str[INET_ADDRSTRLEN];
    int fd;
} Resolver;

typedef struct {
    Resolver list[MAX_RESOLVERS];
    int count;
} ResolverPool;

static bool resolver_pool_add(ResolverPool *pool, const char *ip_str) {
    if (pool->count >= MAX_RESOLVERS) return false;
    struct in_addr addr;
    if (inet_pton(AF_INET, ip_str, &addr) != 1) return false;
    for (int i = 0; i < pool->count; i++) {
        if (strcmp(pool->list[i].ip_str, ip_str) == 0) return false;
    }

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return false;

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    int buf_sz = 4 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(53);
    sin.sin_addr = addr;
    if (connect(fd, (struct sockaddr *)&sin, sizeof(sin)) != 0) {
        close(fd);
        return false;
    }

    strncpy(pool->list[pool->count].ip_str, ip_str, INET_ADDRSTRLEN - 1);
    pool->list[pool->count].ip_str[INET_ADDRSTRLEN - 1] = '\0';
    pool->list[pool->count].fd = fd;
    pool->count++;
    return true;
}

static void load_resolv_conf(ResolverPool *pool, const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) return;
    char line[256];
    while (fgets(line, sizeof(line), fp)) {
        char *p = line;
        while (*p && isspace((unsigned char)*p)) p++;
        if (strncmp(p, "nameserver", 10) != 0) continue;
        p += 10;
        if (!isspace((unsigned char)*p)) continue;
        while (*p && isspace((unsigned char)*p)) p++;
        char *end = p;
        while (*end && !isspace((unsigned char)*end) && *end != '#') end++;
        *end = '\0';
        resolver_pool_add(pool, p);
    }
    fclose(fp);
}

static void resolver_pool_init(ResolverPool *pool, const char *custom_csv) {
    pool->count = 0;
    if (custom_csv && custom_csv[0]) {
        char buf[512];
        strncpy(buf, custom_csv, sizeof(buf) - 1);
        buf[sizeof(buf) - 1] = '\0';
        char *saveptr = NULL;
        char *tok = strtok_r(buf, ", ", &saveptr);
        while (tok) {
            resolver_pool_add(pool, tok);
            tok = strtok_r(NULL, ", ", &saveptr);
        }
        return;
    }
    /* Fast public resolvers + Termux system resolvers */
    static const char *defaults[] = {
        "8.8.8.8", "1.1.1.1", "8.8.4.4", "1.0.0.1", "9.9.9.9"
    };
    for (size_t i = 0; i < sizeof(defaults) / sizeof(defaults[0]); i++) {
        resolver_pool_add(pool, defaults[i]);
    }
    load_resolv_conf(pool, "/data/user/0/ai.antigem/files/usr/etc/resolv.conf");
    load_resolv_conf(pool, "/etc/resolv.conf");
}

static void resolver_pool_close(ResolverPool *pool) {
    for (int i = 0; i < pool->count; i++) {
        if (pool->list[i].fd >= 0) close(pool->list[i].fd);
    }
    pool->count = 0;
}

/* ---------- Wildcard Detection ---------- */
static int detect_wildcard(ResolverPool *pool, const char *domain,
                           uint32_t *wc_ips, int max_wc_ips, int timeout_ms) {
    uint32_t seed = (uint32_t)now_ms() ^ (uint32_t)getpid();
    char labels[3][40];
    char fqdns[3][MAX_DOMAIN_LEN + 1];
    uint16_t txids[3];
    bool done[3] = {false, false, false};
    int hits = 0;
    int wc_count = 0;

    for (int i = 0; i < 3; i++) {
        seed = seed * 1664525U + 1013904223U;
        snprintf(labels[i], sizeof(labels[i]), "wc%08x%x", seed, (unsigned)i + 7);
        int n = snprintf(fqdns[i], sizeof(fqdns[i]), "%s.%s", labels[i], domain);
        if (n < 0 || n > MAX_DOMAIN_LEN) return 0;
        txids[i] = (uint16_t)(0xA100 + i);
    }

    uint8_t pkt[DNS_BUF_SIZE];
    int pkt_len;
    for (int i = 0; i < 3; i++) {
        int ridx = i % pool->count;
        pkt_len = dns_build_query(pkt, sizeof(pkt), txids[i], fqdns[i], DNS_TYPE_A);
        if (pkt_len > 0) send(pool->list[ridx].fd, pkt, (size_t)pkt_len, 0);
    }

    struct pollfd pfds[MAX_RESOLVERS];
    for (int i = 0; i < pool->count; i++) {
        pfds[i].fd = pool->list[i].fd;
        pfds[i].events = POLLIN;
    }

    uint64_t deadline = now_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : 1200);
    while (!g_stop && !(done[0] && done[1] && done[2])) {
        uint64_t t = now_ms();
        if (t >= deadline) break;
        int wait = (int)(deadline - t);
        if (wait > 100) wait = 100;
        int pr = poll(pfds, (nfds_t)pool->count, wait);
        if (pr <= 0) continue;

        for (int r = 0; r < pool->count; r++) {
            if (!(pfds[r].revents & POLLIN)) continue;
            for (;;) {
                ssize_t n = recv(pool->list[r].fd, pkt, sizeof(pkt), 0);
                if (n <= 0) break;
                uint16_t txid = 0;
                uint8_t rcode = 0;
                char qname[MAX_DOMAIN_LEN + 1];
                uint32_t ips[MAX_IPS];
                int ip_count = 0;
                if (!dns_parse_response(pkt, (size_t)n, &txid, &rcode, qname,
                                        sizeof(qname), ips, &ip_count, MAX_IPS, NULL, 0)) {
                    continue;
                }
                for (int i = 0; i < 3; i++) {
                    if (!done[i] && txid == txids[i] && strcasecmp(qname, fqdns[i]) == 0) {
                        done[i] = true;
                        if (rcode == 0 && ip_count > 0) {
                            hits++;
                            for (int k = 0; k < ip_count && wc_count < max_wc_ips; k++) {
                                bool dup = false;
                                for (int m = 0; m < wc_count; m++) {
                                    if (wc_ips[m] == ips[k]) { dup = true; break; }
                                }
                                if (!dup) wc_ips[wc_count++] = ips[k];
                            }
                        }
                    }
                }
            }
        }
    }

    return (hits >= 2) ? wc_count : 0;
}

static bool is_all_wildcard(const uint32_t *ips, int ip_count,
                            const uint32_t *wc_ips, int wc_count) {
    if (wc_count == 0 || ip_count == 0) return false;
    for (int i = 0; i < ip_count; i++) {
        bool match = false;
        for (int k = 0; k < wc_count; k++) {
            if (ips[i] == wc_ips[k]) { match = true; break; }
        }
        if (!match) return false;
    }
    return true;
}

/* ---------- Output Formatting ---------- */
static void ip_to_str(uint32_t ip, char *buf, size_t len) {
    struct in_addr a;
    a.s_addr = ip;
    inet_ntop(AF_INET, &a, buf, (socklen_t)len);
}

static void print_found_dns(const FoundRec *rec, bool quiet) {
    if (quiet) {
        printf("%s\n", rec->fqdn);
        fflush(stdout);
        return;
    }
    char ipbuf[INET_ADDRSTRLEN] = "-";
    if (rec->ip_count > 0) ip_to_str(rec->ips[0], ipbuf, sizeof(ipbuf));

    printf("%s[+]%s %s%-36s%s %s%s%s",
           C.green, C.reset,
           C.bold, rec->fqdn, C.reset,
           C.cyan, ipbuf, C.reset);
    if (rec->ip_count > 1) {
        printf("%s (+%d)%s", C.dim, rec->ip_count - 1, C.reset);
    }
    if (rec->cname[0]) {
        printf(" %s-> %s%s", rec->is_dangling_cname ? C.yellow : C.dim, rec->cname, C.reset);
    }
    printf("\n");
    fflush(stdout);
}

static void print_found_probed(const FoundRec *rec) {
    char ipbuf[INET_ADDRSTRLEN] = "-";
    if (rec->ip_count > 0) ip_to_str(rec->ips[0], ipbuf, sizeof(ipbuf));

    if (!rec->alive) {
        printf("%s[-]%s %s%-34s%s %s%-15s%s %s(no http/https)%s\n",
               C.dim, C.reset,
               C.dim, rec->fqdn, C.reset,
               C.dim, ipbuf, C.reset,
               C.dim, C.reset);
        return;
    }

    const char *sc = C.green;
    if (rec->http_status >= 300 && rec->http_status < 400) sc = C.cyan;
    else if (rec->http_status >= 400 && rec->http_status < 500) sc = C.yellow;
    else if (rec->http_status >= 500 || rec->http_status == 0) sc = C.red;

    printf("%s[+]%s %s%-34s%s %s%-15s%s %s[%s%s",
           C.green, C.reset,
           C.bold, rec->fqdn, C.reset,
           C.dim, ipbuf, C.reset,
           C.dim, C.reset,
           rec->is_https ? C.magenta : C.blue);
    printf("%s%s", rec->is_https ? "HTTPS" : "HTTP", C.reset);
    if (rec->http_status > 0) {
        printf(" %s%d%s", sc, rec->http_status, C.reset);
    }
    if (rec->alpn[0]) {
        printf(" %s%s%s", C.cyan, rec->alpn, C.reset);
    }
    if (rec->tls_ver[0]) {
        printf(" %s%s%s", C.dim, rec->tls_ver, C.reset);
    }
    if (rec->server[0]) {
        printf(" %s| %s%s", C.dim, rec->server, C.reset);
    }
    printf(" %s| %ums%s%s]%s\n", C.dim, rec->latency_ms, C.reset, C.dim, C.reset);
}

/* ---------- Live HTTP/HTTPS + TLS/SNI Probe ---------- */
static int tcp_connect_nonblock(uint32_t ip, uint16_t port, int timeout_ms) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    sin.sin_addr.s_addr = ip;

    int r = connect(fd, (struct sockaddr *)&sin, sizeof(sin));
    if (r == 0) return fd;
    if (errno != EINPROGRESS) {
        close(fd);
        return -1;
    }

    struct pollfd pfd = { .fd = fd, .events = POLLOUT };
    int pr = poll(&pfd, 1, timeout_ms);
    if (pr <= 0) {
        close(fd);
        return -1;
    }
    int so_err = 0;
    socklen_t slen = sizeof(so_err);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void parse_http_headers(const char *resp, FoundRec *rec) {
    if (strncmp(resp, "HTTP/", 5) == 0) {
        const char *sp = strchr(resp, ' ');
        if (sp) rec->http_status = atoi(sp + 1);
    }
    const char *p = resp;
    while ((p = strchr(p, '\n')) != NULL) {
        p++;
        if (*p == '\r' || *p == '\n' || *p == '\0') break;
        if (strncasecmp(p, "server:", 7) == 0) {
            p += 7;
            while (*p == ' ' || *p == '\t') p++;
            size_t i = 0;
            while (*p && *p != '\r' && *p != '\n' && i < sizeof(rec->server) - 1) {
                rec->server[i++] = *p++;
            }
            while (i > 0 && isspace((unsigned char)rec->server[i - 1])) i--;
            rec->server[i] = '\0';
            break;
        }
    }
}

static int ssl_io_wait(int fd, int ssl_err, int timeout_ms) {
    struct pollfd pfd = { .fd = fd, .events = 0 };
    if (ssl_err == SSL_ERROR_WANT_READ) pfd.events = POLLIN;
    else if (ssl_err == SSL_ERROR_WANT_WRITE) pfd.events = POLLOUT;
    else return -1;
    return poll(&pfd, 1, timeout_ms);
}

static bool ssl_handshake_nb(SSL *ssl, int fd, int timeout_ms) {
    uint64_t deadline = now_ms() + (uint64_t)timeout_ms;
    for (;;) {
        int r = SSL_connect(ssl);
        if (r == 1) return true;
        int err = SSL_get_error(ssl, r);
        uint64_t t = now_ms();
        if (t >= deadline) return false;
        if (ssl_io_wait(fd, err, (int)(deadline - t)) <= 0) return false;
    }
}

static bool ssl_send_head_nb(SSL *ssl, int fd, const char *req, size_t req_len,
                             char *resp, size_t resp_cap, int timeout_ms) {
    uint64_t deadline = now_ms() + (uint64_t)timeout_ms;
    size_t sent = 0;
    while (sent < req_len) {
        int n = SSL_write(ssl, req + sent, (int)(req_len - sent));
        if (n > 0) { sent += (size_t)n; continue; }
        int err = SSL_get_error(ssl, n);
        uint64_t t = now_ms();
        if (t >= deadline || ssl_io_wait(fd, err, (int)(deadline - t)) <= 0) return false;
    }
    size_t got = 0;
    while (got + 1 < resp_cap) {
        int n = SSL_read(ssl, resp + got, (int)(resp_cap - 1 - got));
        if (n > 0) {
            got += (size_t)n;
            resp[got] = '\0';
            if (strstr(resp, "\r\n\r\n")) break;
            continue;
        }
        int err = SSL_get_error(ssl, n);
        if (err == SSL_ERROR_ZERO_RETURN && got > 0) break;
        uint64_t t = now_ms();
        if (t >= deadline || ssl_io_wait(fd, err, (int)(deadline - t)) <= 0) break;
    }
    resp[got] = '\0';
    return got > 0;
}

static void probe_one(FoundRec *rec, SSL_CTX *ctx, int timeout_ms) {
    rec->probed = true;
    if (rec->ip_count == 0) return;

    char req[512];
    int req_len = snprintf(req, sizeof(req),
                           "HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: subscan/1.0\r\nConnection: close\r\n\r\n",
                           rec->fqdn);
    if (req_len <= 0) return;

    uint64_t t0 = now_ms();
    int fd = tcp_connect_nonblock(rec->ips[0], 443, timeout_ms);
    if (fd >= 0) {
        SSL *ssl = SSL_new(ctx);
        if (ssl) {
            static const unsigned char alpn_protos[] = { 2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1' };
            SSL_set_alpn_protos(ssl, alpn_protos, sizeof(alpn_protos));
            SSL_set_tlsext_host_name(ssl, rec->fqdn);
            SSL_set_fd(ssl, fd);

            if (ssl_handshake_nb(ssl, fd, timeout_ms)) {
                rec->alive = true;
                rec->is_https = true;
                rec->latency_ms = (uint32_t)(now_ms() - t0);

                const char *ver = SSL_get_version(ssl);
                if (ver) {
                    strncpy(rec->tls_ver, ver, sizeof(rec->tls_ver) - 1);
                    rec->tls_ver[sizeof(rec->tls_ver) - 1] = '\0';
                }

                const unsigned char *ap = NULL;
                unsigned int alen = 0;
                SSL_get0_alpn_selected(ssl, &ap, &alen);
                bool is_h2 = false;
                if (ap && alen > 0 && alen < sizeof(rec->alpn)) {
                    memcpy(rec->alpn, ap, alen);
                    rec->alpn[alen] = '\0';
                    if (strcmp(rec->alpn, "h2") == 0) is_h2 = true;
                }

                if (!is_h2) {
                    char resp[2048];
                    if (ssl_send_head_nb(ssl, fd, req, (size_t)req_len, resp, sizeof(resp), timeout_ms)) {
                        parse_http_headers(resp, rec);
                    }
                }
                SSL_shutdown(ssl);
                SSL_free(ssl);
                close(fd);

                /* If server picked h2, grab HTTP status/Server via a fast http/1.1 TLS request */
                if (is_h2 && !g_stop) {
                    int fd2 = tcp_connect_nonblock(rec->ips[0], 443, timeout_ms);
                    if (fd2 >= 0) {
                        SSL *ssl2 = SSL_new(ctx);
                        if (ssl2) {
                            static const unsigned char alpn_h1[] = { 8, 'h', 't', 't', 'p', '/', '1', '.', '1' };
                            SSL_set_alpn_protos(ssl2, alpn_h1, sizeof(alpn_h1));
                            SSL_set_tlsext_host_name(ssl2, rec->fqdn);
                            SSL_set_fd(ssl2, fd2);
                            if (ssl_handshake_nb(ssl2, fd2, timeout_ms)) {
                                char resp[2048];
                                if (ssl_send_head_nb(ssl2, fd2, req, (size_t)req_len, resp, sizeof(resp), timeout_ms)) {
                                    parse_http_headers(resp, rec);
                                }
                                SSL_shutdown(ssl2);
                            }
                            SSL_free(ssl2);
                        }
                        close(fd2);
                    }
                }
                return;
            }
            SSL_free(ssl);
        }
        close(fd);
    }

    /* Fallback to plain HTTP port 80 */
    t0 = now_ms();
    fd = tcp_connect_nonblock(rec->ips[0], 80, timeout_ms);
    if (fd >= 0) {
        rec->alive = true;
        rec->is_https = false;
        rec->latency_ms = (uint32_t)(now_ms() - t0);

        uint64_t deadline = now_ms() + (uint64_t)timeout_ms;
        size_t sent = 0;
        while (sent < (size_t)req_len) {
            ssize_t n = send(fd, req + sent, (size_t)req_len - sent, 0);
            if (n > 0) { sent += (size_t)n; continue; }
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                struct pollfd pfd = { .fd = fd, .events = POLLOUT };
                uint64_t t = now_ms();
                if (t >= deadline || poll(&pfd, 1, (int)(deadline - t)) <= 0) break;
                continue;
            }
            break;
        }
        char resp[2048];
        size_t got = 0;
        while (got + 1 < sizeof(resp)) {
            ssize_t n = recv(fd, resp + got, sizeof(resp) - 1 - got, 0);
            if (n > 0) {
                got += (size_t)n;
                resp[got] = '\0';
                if (strstr(resp, "\r\n\r\n")) break;
                continue;
            }
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                struct pollfd pfd = { .fd = fd, .events = POLLIN };
                uint64_t t = now_ms();
                if (t >= deadline || poll(&pfd, 1, (int)(deadline - t)) <= 0) break;
                continue;
            }
            break;
        }
        resp[got] = '\0';
        if (got > 0) parse_http_headers(resp, rec);
        close(fd);
    }
}

typedef struct {
    FoundVec *found;
    SSL_CTX *ctx;
    pthread_mutex_t mu;
    size_t next_idx;
    size_t done_count;
    int timeout_ms;
} ProbeState;

static void *probe_worker(void *arg) {
    ProbeState *st = (ProbeState *)arg;
    for (;;) {
        if (g_stop) break;
        pthread_mutex_lock(&st->mu);
        if (st->next_idx >= st->found->len) {
            pthread_mutex_unlock(&st->mu);
            break;
        }
        size_t idx = st->next_idx++;
        pthread_mutex_unlock(&st->mu);

        probe_one(&st->found->items[idx], st->ctx, st->timeout_ms);

        pthread_mutex_lock(&st->mu);
        st->done_count++;
        pthread_mutex_unlock(&st->mu);
    }
    return NULL;
}

/* ---------- Async Raw-UDP Scan Slot ---------- */
typedef struct {
    bool in_use;
    size_t word_idx;
    char fqdn[MAX_DOMAIN_LEN + 1];
    uint16_t txid;
    int resolver_idx;
    int retries_left;
    uint64_t sent_ms;
} ScanSlot;

/* ---------- Config & CLI ---------- */
typedef struct {
    char domain[MAX_DOMAIN_LEN + 1];
    char wordlist[512];
    char out_file[512];
    char resolvers_csv[512];
    int concurrency;
    int timeout_ms;
    int retries;
    bool probe;
    bool filter_wildcard;
    bool quiet;
    bool no_color;
} Config;

static void print_banner(void) {
    printf("%s%sSUBSCAN v%s%s  %s|  Ultra-Fast C Raw-UDP Subdomain Scanner%s\n\n",
           C.bold, C.cyan, VERSION, C.reset, C.dim, C.reset);
}

static void print_usage(const char *prog) {
    printf("Usage: %s [domain] [options]\n\n", prog);
    printf("Options:\n");
    printf("  -w <file>        Custom wordlist file (default: built-in ~%zu words)\n",
           sizeof(BUILTIN_WORDS) / sizeof(BUILTIN_WORDS[0]));
    printf("  -c <num>         Concurrency / in-flight DNS queries (default: 250, max: %d)\n",
           MAX_CONCURRENCY);
    printf("  -t <ms>          DNS timeout per try in ms (default: 1200)\n");
    printf("  -R <num>         Retries per subdomain (default: 2)\n");
    printf("  -r <ip,ip,...>   Custom DNS resolvers (comma-separated IPv4)\n");
    printf("  -p, --probe      Probe found hosts (HTTPS/HTTP status, TLS, ALPN, Server)\n");
    printf("  -o <file>        Save found subdomains to file\n");
    printf("  -W               Disable wildcard DNS filtering\n");
    printf("  -q, --quiet      Print only found subdomain names\n");
    printf("  --no-color       Disable ANSI colors\n");
    printf("  -h, --help       Show this help\n");
}

static void read_line_prompt(const char *prompt, char *buf, size_t len) {
    printf("%s", prompt);
    fflush(stdout);
    if (!fgets(buf, (int)len, stdin)) {
        buf[0] = '\0';
        return;
    }
    trim_inplace(buf);
}

static bool interactive_setup(Config *cfg) {
    char buf[512];
    print_banner();

    read_line_prompt("Domain (e.g. example.com): ", buf, sizeof(buf));
    if (!normalize_domain(buf, cfg->domain, sizeof(cfg->domain))) {
        fprintf(stderr, "%s[!]%s Invalid domain.\n", C.red, C.reset);
        return false;
    }

    read_line_prompt("Wordlist path [Enter = built-in]: ", cfg->wordlist, sizeof(cfg->wordlist));

    read_line_prompt("Concurrency [Enter = 250]: ", buf, sizeof(buf));
    if (buf[0]) {
        int v = atoi(buf);
        if (v >= 1 && v <= MAX_CONCURRENCY) cfg->concurrency = v;
    }

    read_line_prompt("Live HTTP/TLS probe? [y/N]: ", buf, sizeof(buf));
    if (buf[0] == 'y' || buf[0] == 'Y') cfg->probe = true;

    read_line_prompt("Save results to file [Enter = skip]: ", cfg->out_file, sizeof(cfg->out_file));
    printf("\n");
    return true;
}

static bool send_slot(ResolverPool *pool, ScanSlot *slot, int32_t *txid_map, uint16_t *txid_seq) {
    /* Pick an unused TXID */
    uint16_t txid = 0;
    bool got = false;
    for (int tries = 0; tries < 65536; tries++) {
        uint16_t cand = (*txid_seq)++;
        if (cand == 0) cand = (*txid_seq)++;
        if (txid_map[cand] == -1) {
            txid = cand;
            got = true;
            break;
        }
    }
    if (!got) return false;

    uint8_t pkt[DNS_BUF_SIZE];
    int pkt_len = dns_build_query(pkt, sizeof(pkt), txid, slot->fqdn, DNS_TYPE_A);
    if (pkt_len <= 0) return false;

    int fd = pool->list[slot->resolver_idx].fd;
    ssize_t s = send(fd, pkt, (size_t)pkt_len, 0);
    if (s < 0 && errno != EAGAIN && errno != EWOULDBLOCK) return false;

    slot->txid = txid;
    slot->sent_ms = now_ms();
    return true;
}

int main(int argc, char **argv) {
    Config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.concurrency = 250;
    cfg.timeout_ms = 1200;
    cfg.retries = 2;
    cfg.filter_wildcard = true;

    bool interactive = (argc == 1);
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (strcmp(a, "-w") == 0 && i + 1 < argc) {
            strncpy(cfg.wordlist, argv[++i], sizeof(cfg.wordlist) - 1);
        } else if (strcmp(a, "-c") == 0 && i + 1 < argc) {
            cfg.concurrency = atoi(argv[++i]);
            if (cfg.concurrency < 1) cfg.concurrency = 1;
            if (cfg.concurrency > MAX_CONCURRENCY) cfg.concurrency = MAX_CONCURRENCY;
        } else if (strcmp(a, "-t") == 0 && i + 1 < argc) {
            cfg.timeout_ms = atoi(argv[++i]);
            if (cfg.timeout_ms < 200) cfg.timeout_ms = 200;
            if (cfg.timeout_ms > 15000) cfg.timeout_ms = 15000;
        } else if (strcmp(a, "-R") == 0 && i + 1 < argc) {
            cfg.retries = atoi(argv[++i]);
            if (cfg.retries < 0) cfg.retries = 0;
            if (cfg.retries > 10) cfg.retries = 10;
        } else if (strcmp(a, "-r") == 0 && i + 1 < argc) {
            strncpy(cfg.resolvers_csv, argv[++i], sizeof(cfg.resolvers_csv) - 1);
        } else if (strcmp(a, "-o") == 0 && i + 1 < argc) {
            strncpy(cfg.out_file, argv[++i], sizeof(cfg.out_file) - 1);
        } else if (strcmp(a, "-p") == 0 || strcmp(a, "--probe") == 0) {
            cfg.probe = true;
        } else if (strcmp(a, "-W") == 0) {
            cfg.filter_wildcard = false;
        } else if (strcmp(a, "-q") == 0 || strcmp(a, "--quiet") == 0) {
            cfg.quiet = true;
        } else if (strcmp(a, "--no-color") == 0) {
            cfg.no_color = true;
        } else if (a[0] == '-') {
            fprintf(stderr, "Unknown option: %s\n", a);
            print_usage(argv[0]);
            return 1;
        } else if (cfg.domain[0] == '\0') {
            if (!normalize_domain(a, cfg.domain, sizeof(cfg.domain))) {
                fprintf(stderr, "Invalid domain: %s\n", a);
                return 1;
            }
        } else {
            fprintf(stderr, "Unexpected argument: %s\n", a);
            return 1;
        }
    }

    bool use_color = !cfg.no_color && !cfg.quiet && isatty(STDOUT_FILENO);
    init_colors(use_color);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_sigint;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    if (interactive) {
        if (!interactive_setup(&cfg)) return 1;
    } else if (cfg.domain[0] == '\0') {
        print_usage(argv[0]);
        return 1;
    }

    /* Load wordlist */
    StrVec words;
    strvec_init(&words);
    const char *wl_path = cfg.wordlist[0] ? cfg.wordlist : NULL;
    if (!load_wordlist(wl_path, cfg.domain, &words)) {
        fprintf(stderr, "%s[!]%s Failed to load wordlist%s%s\n",
                C.red, C.reset, wl_path ? ": " : "", wl_path ? wl_path : "");
        return 1;
    }
    if (words.len == 0) {
        fprintf(stderr, "%s[!]%s Wordlist is empty.\n", C.red, C.reset);
        strvec_free(&words);
        return 1;
    }

    /* Init resolver pool */
    ResolverPool pool;
    resolver_pool_init(&pool, cfg.resolvers_csv);
    if (pool.count == 0) {
        fprintf(stderr, "%s[!]%s No valid IPv4 DNS resolvers available.\n", C.red, C.reset);
        strvec_free(&words);
        return 1;
    }

    if (!cfg.quiet) {
        if (!interactive) print_banner();
        printf("%sTarget   :%s %s%s%s\n", C.dim, C.reset, C.bold, cfg.domain, C.reset);
        printf("%sWordlist :%s %zu (%s)\n", C.dim, C.reset, words.len, wl_path ? wl_path : "built-in");
        printf("%sResolvers:%s ", C.dim, C.reset);
        for (int i = 0; i < pool.count; i++) {
            printf("%s%s", i > 0 ? ", " : "", pool.list[i].ip_str);
        }
        printf("\n%sThreads  :%s %d concurrent UDP | timeout %dms | retries %d\n",
               C.dim, C.reset, cfg.concurrency, cfg.timeout_ms, cfg.retries);
    }

    /* Wildcard detection */
    uint32_t wc_ips[MAX_WILDCARD_IPS];
    int wc_count = 0;
    if (cfg.filter_wildcard) {
        wc_count = detect_wildcard(&pool, cfg.domain, wc_ips, MAX_WILDCARD_IPS, cfg.timeout_ms);
        if (!cfg.quiet && wc_count > 0) {
            char ipb[INET_ADDRSTRLEN];
            ip_to_str(wc_ips[0], ipb, sizeof(ipb));
            printf("%sWildcard :%s %sDetected (%s%s) — filtering enabled%s\n",
                   C.dim, C.reset, C.yellow, ipb, wc_count > 1 ? "+..." : "", C.reset);
        }
    }
    if (!cfg.quiet) printf("\n");

    /* Allocate async scan state */
    int max_slots = cfg.concurrency;
    if ((size_t)max_slots > words.len) max_slots = (int)words.len;
    ScanSlot *slots = calloc((size_t)max_slots, sizeof(ScanSlot));
    int32_t *txid_map = malloc(65536 * sizeof(int32_t));
    if (!slots || !txid_map) {
        fprintf(stderr, "Out of memory\n");
        free(slots);
        free(txid_map);
        resolver_pool_close(&pool);
        strvec_free(&words);
        return 1;
    }
    for (int i = 0; i < 65536; i++) txid_map[i] = -1;

    FoundVec found;
    foundvec_init(&found);
    StrSet found_set;
    strset_init(&found_set, 256);

    struct pollfd pfds[MAX_RESOLVERS];
    for (int i = 0; i < pool.count; i++) {
        pfds[i].fd = pool.list[i].fd;
        pfds[i].events = POLLIN;
    }

    bool show_progress = !cfg.quiet && isatty(STDERR_FILENO);
    size_t next_word = 0;
    size_t completed = 0;
    size_t timed_out = 0;
    int in_flight = 0;
    int next_resolver = 0;
    uint16_t txid_seq = (uint16_t)((now_ms() & 0x7FFF) + 1);
    uint64_t start_ms = now_ms();
    uint64_t last_prog_ms = 0;
    uint8_t recv_buf[DNS_BUF_SIZE];

    while (!g_stop && (next_word < words.len || in_flight > 0)) {
        /* 1. Fill free slots */
        for (int s = 0; s < max_slots && next_word < words.len && !g_stop; s++) {
            if (slots[s].in_use) continue;
            ScanSlot *sl = &slots[s];
            int n = snprintf(sl->fqdn, sizeof(sl->fqdn), "%s.%s",
                             words.items[next_word], cfg.domain);
            sl->word_idx = next_word++;
            if (n < 0 || n > MAX_DOMAIN_LEN) {
                completed++;
                continue;
            }
            sl->resolver_idx = next_resolver++ % pool.count;
            sl->retries_left = cfg.retries;
            if (send_slot(&pool, sl, txid_map, &txid_seq)) {
                sl->in_use = true;
                txid_map[sl->txid] = s;
                in_flight++;
            } else {
                completed++;
            }
        }

        /* 2. Wait briefly for UDP replies */
        int pr = poll(pfds, (nfds_t)pool.count, 10);
        if (pr > 0) {
            for (int r = 0; r < pool.count; r++) {
                if (!(pfds[r].revents & POLLIN)) continue;
                for (;;) {
                    ssize_t n = recv(pool.list[r].fd, recv_buf, sizeof(recv_buf), 0);
                    if (n <= 0) break;

                    uint16_t txid = 0;
                    uint8_t rcode = 0;
                    char qname[MAX_DOMAIN_LEN + 1];
                    uint32_t ips[MAX_IPS];
                    int ip_count = 0;
                    char cname[MAX_DOMAIN_LEN + 1];

                    if (!dns_parse_response(recv_buf, (size_t)n, &txid, &rcode,
                                            qname, sizeof(qname),
                                            ips, &ip_count, MAX_IPS,
                                            cname, sizeof(cname))) {
                        continue;
                    }

                    int32_t sidx = txid_map[txid];
                    if (sidx < 0 || sidx >= max_slots) continue;
                    ScanSlot *sl = &slots[sidx];
                    if (!sl->in_use || strcasecmp(qname, sl->fqdn) != 0) continue;

                    txid_map[txid] = -1;
                    sl->in_use = false;
                    in_flight--;
                    completed++;

                    if (rcode == 0 && (ip_count > 0 || cname[0] != '\0')) {
                        if (wc_count > 0 && ip_count > 0 &&
                            is_all_wildcard(ips, ip_count, wc_ips, wc_count)) {
                            continue;
                        }
                        if (strset_insert(&found_set, sl->fqdn)) {
                            FoundRec rec;
                            memset(&rec, 0, sizeof(rec));
                            strncpy(rec.fqdn, sl->fqdn, sizeof(rec.fqdn) - 1);
                            rec.ip_count = ip_count;
                            for (int k = 0; k < ip_count; k++) rec.ips[k] = ips[k];
                            strncpy(rec.cname, cname, sizeof(rec.cname) - 1);
                            rec.is_dangling_cname = (ip_count == 0 && cname[0] != '\0');
                            foundvec_push(&found, &rec);

                            if (!cfg.probe) {
                                if (show_progress) {
                                    fprintf(stderr, "\r\033[K");
                                }
                                print_found_dns(&rec, cfg.quiet);
                            }
                        }
                    }
                }
            }
        }

        /* 3. Handle timeouts / retries on a different resolver */
        uint64_t t = now_ms();
        for (int s = 0; s < max_slots; s++) {
            if (!slots[s].in_use) continue;
            if (t - slots[s].sent_ms < (uint64_t)cfg.timeout_ms) continue;

            ScanSlot *sl = &slots[s];
            txid_map[sl->txid] = -1;
            if (sl->retries_left > 0 && !g_stop) {
                sl->retries_left--;
                sl->resolver_idx = (sl->resolver_idx + 1) % pool.count;
                if (send_slot(&pool, sl, txid_map, &txid_seq)) {
                    txid_map[sl->txid] = s;
                    continue;
                }
            }
            sl->in_use = false;
            in_flight--;
            completed++;
            timed_out++;
        }

        /* 4. Live progress line */
        if (show_progress && t - last_prog_ms >= 80) {
            last_prog_ms = t;
            double secs = (double)(t - start_ms) / 1000.0;
            double rate = secs > 0.01 ? (double)completed / secs : 0.0;
            fprintf(stderr, "\r\033[K%s[*]%s %zu/%zu (%.0f%%) | Found: %s%zu%s | %.0f req/s",
                    C.blue, C.reset,
                    completed, words.len,
                    (double)completed * 100.0 / (double)words.len,
                    C.green, found.len, C.reset,
                    rate);
            fflush(stderr);
        }
    }

    if (show_progress) fprintf(stderr, "\r\033[K");
    uint64_t dns_elapsed = now_ms() - start_ms;

    /* Optional HTTP/HTTPS + TLS/SNI probe */
    if (cfg.probe && found.len > 0 && !g_stop) {
        if (!cfg.quiet) {
            printf("%s[*]%s Probing %zu discovered host(s) for HTTP/HTTPS + TLS...\n",
                   C.blue, C.reset, found.len);
        }
        SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
        if (ctx) {
            SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
            int nthreads = (int)found.len;
            if (nthreads > 32) nthreads = 32;
            ProbeState st;
            st.found = &found;
            st.ctx = ctx;
            pthread_mutex_init(&st.mu, NULL);
            st.next_idx = 0;
            st.done_count = 0;
            st.timeout_ms = 2500;

            pthread_t tids[32];
            for (int i = 0; i < nthreads; i++) {
                pthread_create(&tids[i], NULL, probe_worker, &st);
            }
            for (int i = 0; i < nthreads; i++) {
                pthread_join(tids[i], NULL);
            }
            pthread_mutex_destroy(&st.mu);
            SSL_CTX_free(ctx);
        }
        if (!cfg.quiet) {
            for (size_t i = 0; i < found.len; i++) {
                print_found_probed(&found.items[i]);
            }
        } else {
            for (size_t i = 0; i < found.len; i++) {
                printf("%s\n", found.items[i].fqdn);
            }
        }
    } else if (cfg.probe && found.len > 0 && g_stop) {
        for (size_t i = 0; i < found.len; i++) {
            print_found_dns(&found.items[i], cfg.quiet);
        }
    }

    /* Save results to file if requested */
    if (cfg.out_file[0] && found.len > 0) {
        FILE *ofp = fopen(cfg.out_file, "w");
        if (ofp) {
            for (size_t i = 0; i < found.len; i++) {
                fprintf(ofp, "%s\n", found.items[i].fqdn);
            }
            fclose(ofp);
        } else if (!cfg.quiet) {
            fprintf(stderr, "%s[!]%s Could not write %s: %s\n",
                    C.red, C.reset, cfg.out_file, strerror(errno));
        }
    }

    if (!cfg.quiet) {
        double secs = (double)dns_elapsed / 1000.0;
        double rate = secs > 0.001 ? (double)completed / secs : 0.0;
        printf("\n%sDone%s%s: %zu/%zu scanned in %.2fs (%.0f req/s) | %sFound: %zu%s",
               C.bold, g_stop ? " (stopped)" : "", C.reset,
               completed, words.len, secs, rate,
               C.green, found.len, C.reset);
        if (timed_out > 0) printf(" | %sTimeouts: %zu%s", C.yellow, timed_out, C.reset);
        if (cfg.out_file[0] && found.len > 0) printf(" | Saved: %s", cfg.out_file);
        printf("\n");
    }

    strset_free(&found_set);
    foundvec_free(&found);
    free(slots);
    free(txid_map);
    resolver_pool_close(&pool);
    strvec_free(&words);
    return 0;
}
