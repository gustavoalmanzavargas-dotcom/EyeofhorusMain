// C kernel benchmark for the phase-18 Rust-vs-C decision. NOT shipped.
// Computes the same core work as horus-scan features per file: SHA-256
// (OpenSSL EVP, hardware-accelerated), byte histogram/entropy, printable
// ratio, ASCII string stats, and suspicious-needle substring search over
// an ASCII-lowercased copy. It does not implement the full feature
// vector (PE parsing, URL/IP/base64 regex counts, wide strings), so it
// is a *lower bound* on C cost: if even this kernel does not beat the
// full Rust implementation by >15-20%, shipping C is not justified.
//
// Usage: c_scan THREADS FILE...   (prints files/bytes/checksum)
#define _GNU_SOURCE
#include <openssl/evp.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <stdatomic.h>

static const char *NEEDLES[] = {
  "virtualalloc","writeprocessmemory","createremotethread","shellcode",
  "mimikatz","sekurlsa","lsass","ransom","bitcoin","wallet.dat","vssadmin",
  "shadow copy","bcdedit","powershell -enc","encodedcommand",
  "frombase64string","downloadstring","invoke-expression","iex(",
  "wscript.shell","cmd.exe /c","reg add","schtasks /create","cryptencrypt",
  "aesencrypt","keylogger","getasynckeystate","socket","connect(",
  "reverse shell","bind shell","cobalt","meterpreter","beacon","c2",
  "exfiltrat","credential dump"};
#define N_NEEDLES (sizeof(NEEDLES)/sizeof(NEEDLES[0]))

static char **g_files;
static int g_n;
static atomic_int g_next;
static atomic_ullong g_checksum;
static atomic_ullong g_bytes;

static void process(const char *path) {
  FILE *f = fopen(path, "rb");
  if (!f) return;
  fseek(f, 0, SEEK_END);
  long size = ftell(f);
  fseek(f, 0, SEEK_SET);
  if (size < 0) { fclose(f); return; }
  unsigned char *buf = malloc(size ? size : 1);
  if (size && fread(buf, 1, size, f) != (size_t)size) { /* short read: use size */ }
  fclose(f);

  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned int dlen = 0;
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
  EVP_DigestUpdate(ctx, buf, size);
  EVP_DigestFinal_ex(ctx, digest, &dlen);
  EVP_MD_CTX_free(ctx);

  unsigned long counts[256] = {0};
  unsigned long printable = 0, str_count = 0, str_total = 0, run = 0;
  unsigned char *lower = malloc(size ? size : 1);
  for (long i = 0; i < size; i++) {
    unsigned char b = buf[i];
    counts[b]++;
    lower[i] = (b >= 'A' && b <= 'Z') ? b + 32 : b;
    if ((b >= 0x20 && b < 0x7f) || b == 9 || b == 10 || b == 13) printable++;
    if (b >= 0x20 && b < 0x7f) run++;
    else { if (run >= 4) { str_count++; str_total += run; } run = 0; }
  }
  if (run >= 4) { str_count++; str_total += run; }
  double entropy = 0;
  for (int i = 0; i < 256; i++) if (counts[i]) {
    double p = (double)counts[i] / (double)(size ? size : 1);
    entropy -= p * log2(p);
  }
  int hits = 0;
  for (size_t k = 0; k < N_NEEDLES; k++)
    if (memmem(lower, size, NEEDLES[k], strlen(NEEDLES[k]))) hits++;

  unsigned long long acc = digest[0] + printable + str_count + str_total +
    (unsigned long long)(entropy * 1000) + hits;
  atomic_fetch_add(&g_checksum, acc);
  atomic_fetch_add(&g_bytes, (unsigned long long)size);
  free(lower);
  free(buf);
}

static void *worker(void *arg) {
  (void)arg;
  for (;;) {
    int i = atomic_fetch_add(&g_next, 1);
    if (i >= g_n) break;
    process(g_files[i]);
  }
  return NULL;
}

int main(int argc, char **argv) {
  if (argc < 3) { fprintf(stderr, "usage: c_scan THREADS FILE...\n"); return 2; }
  int threads = atoi(argv[1]);
  if (threads < 1) threads = 1;
  g_files = argv + 2;
  g_n = argc - 2;
  pthread_t *th = malloc(sizeof(pthread_t) * threads);
  for (int i = 0; i < threads; i++) pthread_create(&th[i], NULL, worker, NULL);
  for (int i = 0; i < threads; i++) pthread_join(th[i], NULL);
  printf("files=%d bytes=%llu checksum=%llu\n", g_n,
         (unsigned long long)atomic_load(&g_bytes),
         (unsigned long long)atomic_load(&g_checksum));
  return 0;
}
