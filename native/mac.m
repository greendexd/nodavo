#import <Cocoa/Cocoa.h>
#import <ApplicationServices/ApplicationServices.h>
#import <Carbon/Carbon.h>
#include "bridge.h"
#define TAG 0x4e4f4456
static CFMachPortRef tap;
static CFRunLoopRef loop;
static CGPoint cursor;
static CGEventFlags flags;
static uint64_t clickTime;
static int clicks;
static CGPoint clickPoint;
static CGEventFlags maskFor(int key) {
  switch (key) {
  case 55:
  case 54:
    return kCGEventFlagMaskCommand;
  case 56:
  case 60:
    return kCGEventFlagMaskShift;
  case 58:
  case 61:
    return kCGEventFlagMaskAlternate;
  case 59:
  case 62:
    return kCGEventFlagMaskControl;
  case 57:
    return kCGEventFlagMaskAlphaShift;
  case 63:
    return kCGEventFlagMaskSecondaryFn;
  default:
    return 0;
  }
}
static void capture(int active) {
  if (active)
    CGDisplayHideCursor(kCGDirectMainDisplay);
  CGAssociateMouseAndMouseCursorPosition(!active);
  if (!active)
    CGDisplayShowCursor(kCGDirectMainDisplay);
}
API void nd_warp(int x, int y) { CGWarpMouseCursorPosition(CGPointMake(x, y)); }
static int post(int type, int a, int b) {
  CGEventRef e = NULL;
  if (type == MOVE) {
    CGPoint old = cursor;
    cursor = CGPointMake(a, b);
    int button = 0;
    while (button < 8 && !buttons[button])
      button++;
    CGEventType kind = button == 8   ? kCGEventMouseMoved
                       : button == 0 ? kCGEventLeftMouseDragged
                       : button == 1 ? kCGEventRightMouseDragged
                                     : kCGEventOtherMouseDragged;
    e = CGEventCreateMouseEvent(NULL, kind, cursor, button == 8 ? 0 : button);
    if (e) {
      CGEventSetIntegerValueField(e, kCGMouseEventDeltaX, (int)(cursor.x - old.x));
      CGEventSetIntegerValueField(e, kCGMouseEventDeltaY, (int)(cursor.y - old.y));
    }
  } else if (type == BUTTON) {
    CGEventType kind = a == 0   ? (b ? kCGEventLeftMouseDown : kCGEventLeftMouseUp)
                       : a == 1 ? (b ? kCGEventRightMouseDown : kCGEventRightMouseUp)
                                : (b ? kCGEventOtherMouseDown : kCGEventOtherMouseUp);
    e = CGEventCreateMouseEvent(NULL, kind, cursor, a);
    if (b) {
      clicks = now() - clickTime < 450 && fabs(cursor.x - clickPoint.x) < 5 &&
                       fabs(cursor.y - clickPoint.y) < 5
                   ? clicks + 1
                   : 1;
      clickTime = now();
      clickPoint = cursor;
    }
    if (e)
      CGEventSetIntegerValueField(e, kCGMouseEventClickState, clicks);
  } else if (type == WHEEL) {
    e = CGEventCreateScrollWheelEvent(NULL, kCGScrollEventUnitPixel, 2, b, -a);
  } else if (type == KEY) {
    if (a >= 256) {
      int key = a - 256;
      @autoreleasepool {
        NSEvent *n = [NSEvent otherEventWithType:NSEventTypeSystemDefined
                                        location:NSZeroPoint
                                   modifierFlags:(b ? 0xa00 : 0xb00)timestamp:0
                                    windowNumber:0
                                         context:nil
                                         subtype:8
                                           data1:(key << 16) | (b ? 0xa00 : 0xb00)data2:-1];
        if (n.CGEvent)
          e = CGEventCreateCopy(n.CGEvent);
      }
    } else {
      e = CGEventCreateKeyboardEvent(NULL, a, b);
      CGEventFlags flag = maskFor(a);
      if (flag) {
        flags = 0;
        for (int i = 54; i <= 63; i++)
          if (keys[i])
            flags |= maskFor(i);
        if (e)
          CGEventSetType(e, kCGEventFlagsChanged);
      }
    }
  }
  if (!e)
    return 0;
  if (type != KEY || a < 256)
    CGEventSetFlags(e, flags);
  CGEventSetIntegerValueField(e, kCGEventSourceUserData, TAG);
  CGEventPost(kCGHIDEventTap, e);
  CFRelease(e);
  return 1;
}
static CGEventRef callback(CGEventTapProxy proxy, CGEventType t, CGEventRef e, void *ctx) {
  (void)proxy;
  (void)ctx;
  if (t == kCGEventTapDisabledByTimeout || t == kCGEventTapDisabledByUserInput) {
    lock();
    cancel_input();
    unlock();
    if (tap)
      CGEventTapEnable(tap, true);
    return e;
  }
  if (CGEventGetIntegerValueField(e, kCGEventSourceUserData) == TAG)
    return e;
  int swallow = 0;
  int key = (int)CGEventGetIntegerValueField(e, kCGKeyboardEventKeycode);
  int down = t == kCGEventLeftMouseDown || t == kCGEventRightMouseDown || t == kCGEventOtherMouseDown;
  int move = t == kCGEventMouseMoved || t == kCGEventLeftMouseDragged ||
             t == kCGEventRightMouseDragged || t == kCGEventOtherMouseDragged;
  lock();
  if (mode == PENDING &&
      (down || t == kCGEventKeyDown || t == kCGEventFlagsChanged || t == kCGEventScrollWheel)) {
    cancel_input();
  } else if (mode && t == kCGEventKeyDown && key == 53 &&
             (CGEventGetFlags(e) & kCGEventFlagMaskControl) &&
             (CGEventGetFlags(e) & kCGEventFlagMaskAlternate)) {
    cancel_input();
    swallow = 1;
  } else if (mode == TARGET) {
    if (down || t == kCGEventKeyDown)
      cancel_input();
  } else if (mode == IDLE || mode == PENDING) {
    if (t == kCGEventMouseMoved &&
        !(CGEventGetFlags(e) & (kCGEventFlagMaskControl | kCGEventFlagMaskCommand |
                                kCGEventFlagMaskShift | kCGEventFlagMaskAlternate))) {
      CGPoint p = CGEventGetLocation(e);
      enqueue(SAMPLE, p.x, p.y, CGEventGetIntegerValueField(e, kCGMouseEventDeltaX),
              CGEventGetIntegerValueField(e, kCGMouseEventDeltaY));
    }
  } else {
    swallow = 1;
    if (move)
      enqueue(MOVE, CGEventGetIntegerValueField(e, kCGMouseEventDeltaX),
              CGEventGetIntegerValueField(e, kCGMouseEventDeltaY), 0, 0);
    else if (t == kCGEventScrollWheel) {
      int x = CGEventGetIntegerValueField(e, kCGScrollWheelEventPointDeltaAxis2);
      int y = CGEventGetIntegerValueField(e, kCGScrollWheelEventPointDeltaAxis1);
      enqueue(WHEEL, -x, y, 0, 0);
    } else if (t == kCGEventKeyDown || t == kCGEventKeyUp)
      enqueue(KEY, key, t == kCGEventKeyDown, 0, 0);
    else if (t == kCGEventFlagsChanged) {
      if (key == kVK_Function) {
        // Globe is a single modifier. Repeated flag notifications aren't taps.
        int pressed = !!(CGEventGetFlags(e) & kCGEventFlagMaskSecondaryFn);
        if (pressed != keys[key]) {
          keys[key] = pressed;
          enqueue(KEY, key, pressed, 0, 0);
        }
      } else if (key == 57) {
        enqueue(KEY, 57, 1, 0, 0);
        enqueue(KEY, 57, 0, 0, 0);
      } else if (maskFor(key)) {
        keys[key] = !!(CGEventGetFlags(e) & maskFor(key)) && !keys[key];
        enqueue(KEY, key, keys[key], 0, 0);
      }
    } else if (t == (CGEventType)NSEventTypeSystemDefined) {
      @autoreleasepool {
        NSEvent *n = [NSEvent eventWithCGEvent:e];
        if (n.subtype == 8)
          enqueue(KEY, 256 + ((n.data1 >> 16) & 255), ((n.data1 >> 8) & 255) == 10, 0, 0);
        else
          swallow = 0;
      }
    } else
      enqueue(BUTTON, CGEventGetIntegerValueField(e, kCGMouseEventButtonNumber), down, 0, 0);
  }
  unlock();
  return swallow ? NULL : e;
}
static void *worker(void *arg) {
  (void)arg;
  @autoreleasepool {
    CGEventMask mask = 0;
    int types[] = {1, 2, 3, 4, 5, 6, 7, 10, 11, 12, 14, 22, 25, 26, 27};
    for (unsigned i = 0; i < sizeof(types) / sizeof(int); i++)
      mask |= CGEventMaskBit(types[i]);
    tap = CGEventTapCreate(kCGSessionEventTap, kCGHeadInsertEventTap, kCGEventTapOptionDefault, mask,
                           callback, NULL);
    if (tap) {
      CFRunLoopSourceRef source = CFMachPortCreateRunLoopSource(NULL, tap, 0);
      CFRunLoopAddSource(CFRunLoopGetCurrent(), source, kCFRunLoopDefaultMode);
      lock();
      loop = CFRunLoopGetCurrent();
      ready = 1;
      unlock();
      for (;;) {
        lock();
        int active = running;
        unlock();
        if (!active)
          break;
        CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.1, false);
        watch();
        if (IsSecureEventInputEnabled()) {
          lock();
          if (mode)
            cancel_input();
          unlock();
        }
      }
      lock();
      change(IDLE);
      ready = 0;
      loop = NULL;
      unlock();
      CFMachPortInvalidate(tap);
      CFRelease(source);
      CFRelease(tap);
      tap = NULL;
    }
    lock();
    running = 0;
    unlock();
  }
  return NULL;
}
static pthread_t thread;
static int started;
API void nd_start(void) {
  lock();
  if (!running && !started) {
    running = 1;
    started = pthread_create(&thread, NULL, worker, NULL) == 0;
    if (!started)
      running = 0;
  }
  unlock();
}
API void nd_stop(void) {
  lock();
  running = 0;
  change(IDLE);
  if (loop)
    CFRunLoopStop(loop);
  unlock();
  if (started) {
    pthread_join(thread, NULL);
    started = 0;
  }
}
API int nd_clip_seq(void) {
  @autoreleasepool {
    return (int)[NSPasteboard generalPasteboard].changeCount;
  }
}

// Honor native privacy hints before requesting any clipboard contents.
API int nd_clip_private(void) {
  @autoreleasepool {
    NSPasteboard *p = [NSPasteboard generalPasteboard];
    for (NSString *type in p.types) {
      NSString *name = type.lowercaseString;
      if ([name containsString:@"concealed"] || [name containsString:@"transient"] ||
          [name containsString:@"password"] || [name containsString:@"autogenerated"] ||
          [name containsString:@"org.nspasteboard.source.remote"] ||
          [type isEqualToString:NSPasteboardTypeFileURL])
        return 1;
    }
    return 0;
  }
}
API int nd_clip_file(char *out, int size) {
  @autoreleasepool {
    NSArray *items =
        [[NSPasteboard generalPasteboard] readObjectsForClasses:@[ NSURL.class ]
                                                        options:@{
                                                          NSPasteboardURLReadingFileURLsOnlyKey : @YES
                                                        }];
    if (items.count != 1)
      return 0;
    NSURL *url = items.firstObject;
    if (!url.isFileURL || url.host.length)
      return 0;
    return [url.path getCString:out maxLength:size encoding:NSUTF8StringEncoding];
  }
}

API int nd_permission(int prompt) {
  @autoreleasepool {
    if (!prompt)
      return AXIsProcessTrusted();
    NSDictionary *options = @{(__bridge NSString *)kAXTrustedCheckOptionPrompt : @YES};
    BOOL ok = AXIsProcessTrustedWithOptions((__bridge CFDictionaryRef)options);
    if (!ok)
      dispatch_async(dispatch_get_main_queue(), ^{
        [[NSWorkspace sharedWorkspace]
            openURL:[NSURL URLWithString:@"x-apple.systempreferences:com.apple.preference.security?"
                                         @"Privacy_Accessibility"]];
      });
    return ok;
  }
}
API int nd_unlocked(void) {
  @autoreleasepool {
    NSDictionary *session = CFBridgingRelease(CGSessionCopyCurrentDictionary());
    return session && ![session[@"CGSSessionScreenIsLocked"] boolValue] &&
           [session[(__bridge NSString *)kCGSessionOnConsoleKey] boolValue];
  }
}
API int nd_displays(NdDisplay *out) {
  @autoreleasepool {
    CGDirectDisplayID ids[16];
    uint32_t n = 0;
    if (CGGetActiveDisplayList(16, ids, &n) != kCGErrorSuccess)
      return 0;
    int count = 0;
    for (uint32_t i = 0; i < n; i++) {
      CGDirectDisplayID id = ids[i];
      if (CGDisplayMirrorsDisplay(id) != kCGNullDirectDisplay)
        continue;
      CGRect b = CGDisplayBounds(id);
      CGDisplayModeRef display = CGDisplayCopyDisplayMode(id);
      if (!display)
        continue;
      int pw = CGDisplayModeGetPixelWidth(display), ph = CGDisplayModeGetPixelHeight(display);
      CGDisplayModeRelease(display);
      NdDisplay *s = &out[count++];
      *s = (NdDisplay){id,
                       b.origin.x,
                       b.origin.y,
                       b.size.width,
                       b.size.height,
                       pw,
                       ph,
                       round(pw * 1000.0 / b.size.width),
                       CGDisplayIsMain(id),
                       {0}};
      NSString *name = CGDisplayIsBuiltin(id) ? @"Встроенный дисплей" : @"Дисплей";
      [name getCString:s->name maxLength:256 encoding:NSUTF8StringEncoding];
    }
    return count;
  }
}
