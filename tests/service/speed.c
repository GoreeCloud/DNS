/* SPDX-License-Identifier: Apache-2.0
   Asks for remembered names as fast as the answers come. For `speed.py`: speed <port> <seconds> <callers> <at once for each> <names>
   Prints: answers in a second, milliseconds for half of them, for 95 of 100 and for 99 of 100, lost, wrong */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
enum { SLOTS = 65536, STEPS = 200000 }; /* a step is 10 microseconds */
static int port, at_once, names; static double until;
typedef struct { int id; long got, lost, wrong; unsigned *took; } caller;
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static int question(unsigned char *b, int id, int n) {
  static const unsigned char head[12] = { 0, 0, 1, 32, 0, 1 }, tail[] = { 5, 's', 'p', 'e', 'e', 'd', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1 };
  memcpy(b, head, 12); b[0] = id >> 8; b[1] = id; int l = sprintf((char *)b + 13, "n%d", n); b[12] = l; memcpy(b + 13 + l, tail, sizeof tail); return 13 + l + sizeof tail;
}
static void *call(void *x) {
  caller *c = x; double *sent = calloc(SLOTS, sizeof *sent); unsigned char b[2048]; int next = 1, s = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(0x7f000a01 + c->id) }; struct timeval limit = { 0, 500000 };
  setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit);
  if (bind(s, (void *)&a, sizeof a)) { perror("bind"); exit(1); }
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = htons(port); if (connect(s, (void *)&a, sizeof a)) { perror("connect"); exit(1); }
#define ASK() do { int id = next++ % SLOTS; if (sent[id]) c->lost++; sent[id] = now(); if (send(s, b, question(b, id, (id * 7 + c->id) % names), 0) < 0) perror("send"); } while (0)
  for (int i = 0; i < at_once; i++) ASK();
  while (now() < until) {
    ssize_t n = recv(s, b, sizeof b, 0);
    if (n < 0) { for (int i = 0; i < SLOTS; i++) if (sent[i]) { sent[i] = 0; c->lost++; } for (int i = 0; i < at_once; i++) ASK(); continue; }
    int id = b[0] << 8 | b[1]; if (n < 12 || !sent[id]) { c->wrong++; continue; }
    if (!(b[2] & 128) || (b[3] & 15) || !b[7]) c->wrong++; else c->got++;
    long step = (now() - sent[id]) * 1e5; c->took[step < STEPS ? step : STEPS - 1]++; sent[id] = 0; ASK();
  }
  free(sent); close(s); return NULL;
}
int main(int argc, char **argv) {
  if (argc != 6) return 2;
  port = atoi(argv[1]); double seconds = atof(argv[2]); int n = atoi(argv[3]); at_once = atoi(argv[4]); names = atoi(argv[5]);
  caller *c = calloc(n, sizeof *c); pthread_t *t = calloc(n, sizeof *t); double start = now(); until = start + seconds;
  for (int i = 0; i < n; i++) { c[i].id = i; c[i].took = calloc(STEPS, sizeof(unsigned)); pthread_create(&t[i], NULL, call, &c[i]); }
  long got = 0, lost = 0, wrong = 0, seen = 0, all = 0; for (int i = 0; i < n; i++) { pthread_join(t[i], NULL); got += c[i].got; lost += c[i].lost; wrong += c[i].wrong; }
  double took = now() - start, part[3] = { .5, .95, .99 }, at[3] = { 0 };
  for (int i = 0; i < n; i++) for (int j = 0; j < STEPS; j++) all += c[i].took[j];
  int k = 0; for (int j = 0; j < STEPS && k < 3; j++) { for (int i = 0; i < n; i++) seen += c[i].took[j]; while (k < 3 && all && seen >= part[k] * all) at[k++] = (j + 1) / 100.0; }
  printf("%.0f %.2f %.2f %.2f %ld %ld\n", got / took, at[0], at[1], at[2], lost, wrong); return 0;
}
