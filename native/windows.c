#include "bridge.h"
#include <windowsx.h>
#define TAG 0x4e4f4456
static HANDLE thread;
static DWORD tid;
static HHOOK mouseHook, keyHook;
static POINT anchor, origin;
static HWND cover;
static int ctrl, alt;
static LRESULT CALLBACK blank(HWND wnd, UINT msg, WPARAM w, LPARAM l) {
  if (msg == WM_APP + 1) {
    lock();
    int ok = change((int)w);
    unlock();
    return ok;
  }
  if (msg == WM_APP + 2)
    return nd_apply((int)w, (int)(int32_t)(l & 0xffffffff), (int)(l >> 32));
  if (msg == WM_SETCURSOR) {
    SetCursor(NULL);
    return TRUE;
  }
  if (msg == WM_APP) {
    if (!w)
      ShowWindow(wnd, SW_HIDE);
    else {
      SetWindowPos(wnd, HWND_TOPMOST, anchor.x - 3, anchor.y - 3, 7, 7, SWP_NOACTIVATE | SWP_SHOWWINDOW);
      SetCursor(NULL);
    }
    return 0;
  }
  return DefWindowProcW(wnd, msg, w, l);
}
// Execute SendInput on the hook thread. A caller holding the queue lock on
// a second thread must never wait for a synchronous hook callback.
API int nd_mode(int next) { return cover ? (int)SendMessageW(cover, WM_APP + 1, next, 0) : 0; }
API int nd_post(int kind, int a, int b) {
  LPARAM xy = (LPARAM)(((uint64_t)(uint32_t)b << 32) | (uint32_t)a);
  return cover ? (int)SendMessageW(cover, WM_APP + 2, kind, xy) : 0;
}
static void capture(int active) {
  if (active) {
    GetCursorPos(&origin);
    MONITORINFO info = {.cbSize = sizeof info};
    GetMonitorInfoW(MonitorFromPoint(origin, MONITOR_DEFAULTTONEAREST), &info);
    anchor.x = (info.rcMonitor.left + info.rcMonitor.right) / 2;
    anchor.y = (info.rcMonitor.top + info.rcMonitor.bottom) / 2;
    ctrl = alt = 0;
  }
  PostMessageW(cover, WM_APP, active, 0);
  POINT p = active ? anchor : origin;
  SetCursorPos(p.x, p.y);
}
API void nd_warp(int x, int y) { SetCursorPos(x, y); }
static int post(int kind, int a, int b) {
  INPUT i = {0};
  i.type = INPUT_MOUSE;
  i.mi.dwExtraInfo = TAG;
  if (kind == MOVE) {
    int width = GetSystemMetrics(SM_CXVIRTUALSCREEN), height = GetSystemMetrics(SM_CYVIRTUALSCREEN);
    if (!width || !height)
      return 0;
    i.mi.dx = (LONG)(((a - GetSystemMetrics(SM_XVIRTUALSCREEN)) + 0.5) * 65536.0 / width);
    i.mi.dy = (LONG)(((b - GetSystemMetrics(SM_YVIRTUALSCREEN)) + 0.5) * 65536.0 / height);
    i.mi.dwFlags = MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK | MOUSEEVENTF_MOVE;
  } else if (kind == BUTTON) {
    if (a == 0)
      i.mi.dwFlags = b ? MOUSEEVENTF_LEFTDOWN : MOUSEEVENTF_LEFTUP;
    else if (a == 1)
      i.mi.dwFlags = b ? MOUSEEVENTF_RIGHTDOWN : MOUSEEVENTF_RIGHTUP;
    else if (a == 2)
      i.mi.dwFlags = b ? MOUSEEVENTF_MIDDLEDOWN : MOUSEEVENTF_MIDDLEUP;
    else {
      i.mi.dwFlags = b ? MOUSEEVENTF_XDOWN : MOUSEEVENTF_XUP;
      i.mi.mouseData = a == 3 ? XBUTTON1 : XBUTTON2;
    }
  } else if (kind == WHEEL) {
    if (a && b && !post(WHEEL, a, 0))
      return 0;
    i.mi.dwFlags = b ? MOUSEEVENTF_WHEEL : MOUSEEVENTF_HWHEEL;
    i.mi.mouseData = 3 * (b ? b : a);
  } else if (kind == KEY) {
    i.type = INPUT_KEYBOARD;
    i.ki.dwExtraInfo = TAG;
    i.ki.wScan = a & 255;
    i.ki.dwFlags =
        KEYEVENTF_SCANCODE | (b ? 0 : KEYEVENTF_KEYUP) | ((a & 256) ? KEYEVENTF_EXTENDEDKEY : 0);
  }
  return SendInput(1, &i, sizeof(INPUT)) == 1;
}
static LRESULT CALLBACK keyProc(int code, WPARAM msg, LPARAM data) {
  KBDLLHOOKSTRUCT *k = (KBDLLHOOKSTRUCT *)data;
  if (code != HC_ACTION || (k->flags & LLKHF_INJECTED) || k->dwExtraInfo == TAG)
    return CallNextHookEx(NULL, code, msg, data);
  int down = !(k->flags & LLKHF_UP), block = 0;
  lock();
  if ((mode == TARGET || mode == PENDING) && down)
    cancel_input();
  else if (mode == SOURCE) {
    block = 1;
    int sc = k->scanCode & 255;
    if (sc == 0x1d)
      ctrl = down;
    if (sc == 0x38)
      alt = down;
    if (k->vkCode == VK_ESCAPE && ctrl && alt && down)
      cancel_input();
    else if (sc)
      enqueue(KEY, sc | ((k->flags & LLKHF_EXTENDED) ? 256 : 0), down, 0, 0);
  }
  unlock();
  return block ? 1 : CallNextHookEx(NULL, code, msg, data);
}
static int held(void) {
  const int keys[] = {VK_LBUTTON, VK_RBUTTON, VK_MBUTTON, VK_XBUTTON1, VK_XBUTTON2,
                      VK_SHIFT,   VK_MENU,    VK_CONTROL, VK_LWIN,     VK_RWIN};
  for (unsigned i = 0; i < sizeof(keys) / sizeof(int); i++)
    if (GetAsyncKeyState(keys[i]) & 0x8000)
      return 1;
  return 0;
}
static LRESULT CALLBACK mouseProc(int code, WPARAM msg, LPARAM data) {
  MSLLHOOKSTRUCT *m = (MSLLHOOKSTRUCT *)data;
  if (code != HC_ACTION || (m->flags & LLMHF_INJECTED) || m->dwExtraInfo == TAG)
    return CallNextHookEx(NULL, code, msg, data);
  int down = msg == WM_LBUTTONDOWN || msg == WM_RBUTTONDOWN || msg == WM_MBUTTONDOWN ||
             msg == WM_XBUTTONDOWN,
      block = 0;
  lock();
  if (mode == TARGET) {
    if (down)
      cancel_input();
  } else if (mode == PENDING && (down || msg == WM_MOUSEWHEEL || msg == WM_MOUSEHWHEEL)) {
    cancel_input();
  } else if (mode == IDLE || mode == PENDING) {
    if (msg == WM_MOUSEMOVE && !held()) {
      POINT p;
      GetCursorPos(&p);
      enqueue(SAMPLE, m->pt.x, m->pt.y, m->pt.x - p.x, m->pt.y - p.y);
    }
  } else {
    block = 1;
    if (msg == WM_MOUSEMOVE) {
      int x = m->pt.x - anchor.x, y = m->pt.y - anchor.y;
      if (x || y)
        enqueue(MOVE, x, y, 0, 0);
    } else if (msg == WM_MOUSEWHEEL || msg == WM_MOUSEHWHEEL) {
      int delta = (short)HIWORD(m->mouseData) / 3;
      enqueue(WHEEL, msg == WM_MOUSEHWHEEL ? delta : 0, msg == WM_MOUSEWHEEL ? delta : 0, 0, 0);
    } else {
      int button = msg == WM_LBUTTONDOWN || msg == WM_LBUTTONUP   ? 0
                   : msg == WM_RBUTTONDOWN || msg == WM_RBUTTONUP ? 1
                   : msg == WM_MBUTTONDOWN || msg == WM_MBUTTONUP ? 2
                   : HIWORD(m->mouseData) == XBUTTON1             ? 3
                                                                  : 4;
      enqueue(BUTTON, button, down, 0, 0);
    }
  }
  unlock();
  return block ? 1 : CallNextHookEx(NULL, code, msg, data);
}
static DWORD WINAPI worker(void *unused) {
  SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
  HINSTANCE app = GetModuleHandleW(NULL);
  WNDCLASSW cls = {.lpfnWndProc = blank, .hInstance = app, .lpszClassName = L"NodavoCursor"};
  RegisterClassW(&cls);
  cover = CreateWindowExW(WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW | WS_EX_LAYERED, cls.lpszClassName, L"",
                          WS_POPUP, 0, 0, 7, 7, NULL, NULL, app, NULL);
  SetLayeredWindowAttributes(cover, 0, 1, LWA_ALPHA);
  mouseHook = SetWindowsHookExW(WH_MOUSE_LL, mouseProc, app, 0);
  keyHook = SetWindowsHookExW(WH_KEYBOARD_LL, keyProc, app, 0);
  UINT_PTR timer = SetTimer(NULL, 0, 100, NULL);
  lock();
  ready = mouseHook && keyHook && timer && cover;
  int ok = ready && running;
  unlock();
  MSG msg;
  while (ok && GetMessageW(&msg, NULL, 0, 0) > 0) {
    if (msg.message == WM_TIMER)
      watch();
    else
      DispatchMessageW(&msg);
    lock();
    ok = running;
    unlock();
  }
  lock();
  change(IDLE);
  ready = running = 0;
  unlock();
  if (timer)
    KillTimer(NULL, timer);
  if (keyHook)
    UnhookWindowsHookEx(keyHook);
  if (mouseHook)
    UnhookWindowsHookEx(mouseHook);
  DestroyWindow(cover);
  UnregisterClassW(cls.lpszClassName, app);
  return 0;
}
API void nd_start(void) {
  lock();
  if (!thread) {
    running = 1;
    thread = CreateThread(NULL, 0, worker, NULL, 0, &tid);
  }
  unlock();
}
API void nd_stop(void) {
  lock();
  running = 0;
  unlock();
  if (thread) {
    PostThreadMessageW(tid, WM_QUIT, 0, 0);
    WaitForSingleObject(thread, INFINITE);
    CloseHandle(thread);
    thread = NULL;
    cover = NULL;
  }
}
API int nd_clip_seq(void) { return (int)GetClipboardSequenceNumber(); }

#include <shellapi.h>
API int nd_clip_private(void) {
  if (IsClipboardFormatAvailable(CF_HDROP))
    return 1;
  UINT hidden = RegisterClipboardFormatW(L"ExcludeClipboardContentFromMonitorProcessing");
  if (IsClipboardFormatAvailable(hidden))
    return 1;
  if (!OpenClipboard(NULL))
    return 1;
  const wchar_t *names[] = {L"CanIncludeInClipboardHistory", L"CanUploadToCloudClipboard"};
  int sensitive = 0;
  for (int i = 0; i < 2; i++) {
    HANDLE h = GetClipboardData(RegisterClipboardFormatW(names[i]));
    if (h) {
      DWORD *p = GlobalLock(h);
      if (!p || GlobalSize(h) < sizeof(DWORD) || !*p)
        sensitive = 1;
      if (p)
        GlobalUnlock(h);
    }
  }
  CloseClipboard();
  return sensitive;
}
API int nd_clip_file(char *out, int size) {
  if (!OpenClipboard(NULL))
    return 0;
  HDROP drop = (HDROP)GetClipboardData(CF_HDROP);
  int ok = 0;
  if (drop && DragQueryFileW(drop, 0xffffffff, NULL, 0) == 1) {
    UINT len = DragQueryFileW(drop, 0, NULL, 0);
    if (len > 0 && len < 32767) {
      wchar_t *file = calloc(len + 1, sizeof(wchar_t));
      if (file && DragQueryFileW(drop, 0, file, len + 1) == len && file[1] == L':' && file[2] == L'\\')
        ok = WideCharToMultiByte(CP_UTF8, 0, file, -1, out, size, NULL, NULL) > 0;
      free(file);
    }
  }
  CloseClipboard();
  return ok;
}

API int nd_permission(int prompt) { return 1; }
API int nd_unlocked(void) {
  HDESK d = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
  if (!d)
    return 0;
  wchar_t name[128] = {0};
  DWORD needed;
  int ok = GetUserObjectInformationW(d, UOI_NAME, name, sizeof name, &needed) &&
           _wcsicmp(name, L"Default") == 0;
  CloseDesktop(d);
  return ok;
}
#include <shellscalingapi.h>
typedef struct {
  NdDisplay *out;
  int count;
} DisplayList;
static BOOL CALLBACK collect(HMONITOR mon, HDC dc, LPRECT area, LPARAM data) {
  DisplayList *l = (DisplayList *)data;
  if (l->count >= 16)
    return FALSE;
  MONITORINFOEXW info = {0};
  info.cbSize = sizeof info;
  if (!GetMonitorInfoW(mon, (LPMONITORINFO)&info))
    return TRUE;
  UINT dpi = 96, dy = 96;
  GetDpiForMonitor(mon, MDT_EFFECTIVE_DPI, &dpi, &dy);
  RECT a = info.rcMonitor;
  int w = a.right - a.left, h = a.bottom - a.top;
  unsigned id = 0;
  for (int i = 0; i < 32 && info.szDevice[i]; i++)
    id = id * 31 + info.szDevice[i];
  NdDisplay *s = &l->out[l->count++];
  *s = (NdDisplay){(int)(id & 0x7fffffff),
                   a.left,
                   a.top,
                   w,
                   h,
                   w,
                   h,
                   (int)(dpi * 1000 / 96),
                   !!(info.dwFlags & MONITORINFOF_PRIMARY),
                   {0}};
  DISPLAY_DEVICEW device = {0};
  device.cb = sizeof device;
  if (EnumDisplayDevicesW(info.szDevice, 0, &device, 0))
    WideCharToMultiByte(CP_UTF8, 0, device.DeviceString, -1, s->name, 256, NULL, NULL);
  return TRUE;
}
API int nd_displays(NdDisplay *out) {
  DisplayList list = {out, 0};
  DPI_AWARENESS_CONTEXT previous =
      SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
  EnumDisplayMonitors(NULL, NULL, collect, (LPARAM)&list);
  if (previous)
    SetThreadDpiAwarenessContext(previous);
  return list.count;
}
