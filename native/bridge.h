// One hook thread, one consumer. Hooks never run JS or touch the network.
// Only absolute pointer samples leave this module in idle mode.
#pragma once
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#define API __declspec(dllexport)
static SRWLOCK mutex = SRWLOCK_INIT;
static void lock(void) { AcquireSRWLockExclusive(&mutex); }
static void unlock(void) { ReleaseSRWLockExclusive(&mutex); }
static uint64_t now(void) { return GetTickCount64(); }
#else
#include <pthread.h>
#include <time.h>
#define API __attribute__((visibility("default")))
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static void lock(void) { pthread_mutex_lock(&mutex); }
static void unlock(void) { pthread_mutex_unlock(&mutex); }
static uint64_t now(void) { return clock_gettime_nsec_np(CLOCK_MONOTONIC) / 1000000; }
#endif

enum { IDLE, SOURCE, TARGET, PENDING };
enum { SAMPLE = 1, MOVE, BUTTON, WHEEL, KEY, CANCEL };
typedef struct {
  int32_t kind, a, b, c, d;
} Event;
typedef struct {
  int32_t id, x, y, w, h, pw, ph, scale, main;
  char name[256];
} NdDisplay;
typedef void (*NdSignal)(void);
static NdSignal signal_ready;
API void nd_signal(NdSignal cb) {
  lock();
  signal_ready = cb;
  unlock();
}
static Event events[1024];
static unsigned count;
static int mode, ready, running;
static uint64_t heartbeat;
static unsigned char keys[512], buttons[8];
static int post(int kind, int a, int b);
static void capture(int active);
static int change(int next) {
  if (next < 0 || next > PENDING || (next && !ready))
    return 0;
#ifdef __APPLE__
  if (next && IsSecureEventInputEnabled())
    return 0;
#endif
  // Physical activity can revoke a pending switch before the remote ack arrives.
  if (next == SOURCE && mode != PENDING)
    return 0;
  if (mode == SOURCE)
    capture(0);
  if (mode == TARGET) {
    for (int i = 0; i < 512; i++)
      if (keys[i]) {
        keys[i] = 0;
        post(KEY, i, 0);
      }
    for (int i = 0; i < 8; i++)
      if (buttons[i]) {
        buttons[i] = 0;
        post(BUTTON, i, 0);
      }
  }
  memset(keys, 0, sizeof keys);
  memset(buttons, 0, sizeof buttons);
  count = 0;
  mode = next;
  heartbeat = now();
  if (mode == SOURCE)
    capture(1);
  return 1;
}
static void cancel_input(void) {
  change(IDLE);
  events[count++] = (Event){CANCEL, 0, 0, 0, 0};
  if (signal_ready)
    signal_ready();
}
static void watch(void) {
  lock();
  if (mode && now() - heartbeat > 1100)
    cancel_input();
  unlock();
}
static void enqueue(int kind, int a, int b, int c, int d) {
  if (count && kind == MOVE && events[count - 1].kind == MOVE) {
    Event *last = &events[count - 1];
    if (abs(last->a) < 32768 && abs(last->b) < 32768) {
      last->a += a;
      last->b += b;
      return;
    }
  }
  if (count == 1024) {
    cancel_input();
    return;
  }
  events[count++] = (Event){kind, a, b, c, d};
  if (count == 1 && signal_ready)
    signal_ready();
}
#ifndef _WIN32
API int nd_mode(int next) {
  lock();
  int ok = change(next);
  unlock();
  return ok;
}
#endif
API int nd_poll(Event *out) {
  lock();
  heartbeat = now();
  int n = ready ? (int)count : -1;
  if (n > 0) {
    memcpy(out, events, n * sizeof(Event));
    memset(events, 0, n * sizeof(Event));
  }
  count = 0;
  unlock();
  return n;
}
#ifdef _WIN32
static int nd_apply(int kind, int a, int b) {
#else
API int nd_post(int kind, int a, int b) {
#endif
  lock();
  int ok = 0;
  if (mode == TARGET) {
    if (kind == KEY && a >= 0 && a < 512)
      keys[a] = !!b;
    else if (kind == BUTTON && a >= 0 && a < 8)
      buttons[a] = !!b;
    else if (kind != MOVE && kind != WHEEL) {
      unlock();
      return 0;
    }
    ok = post(kind, a, b);
    if (!ok)
      cancel_input();
  }
  unlock();
  return ok;
}
API int nd_ready(void) {
  lock();
  int r = ready;
  unlock();
  return r;
}
