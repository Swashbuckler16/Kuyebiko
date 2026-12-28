"""Pull only future events from local, existing Windows Event Log channels."""

import ctypes as c
import sys
from ctypes import wintypes as w
from typing import Protocol


class Reader(Protocol):
    def read(self, limit: int) -> list[str]: ...
    def close(self) -> None: ...


class Subscription:
    def __init__(self, channel: str, query: str):
        if sys.platform != "win32":
            raise NotImplementedError("Windows Event Log requires Windows")
        api = c.WinDLL("wevtapi", use_last_error=True)
        kernel = c.WinDLL("kernel32", use_last_error=True)
        handle = w.HANDLE
        number = w.DWORD
        ptr = c.POINTER

        def bind(fn, result, *args):
            fn.argtypes = args
            fn.restype = result
            return fn

        create = bind(kernel.CreateEventW, handle, handle, w.BOOL, w.BOOL, w.LPCWSTR)
        self._release = bind(kernel.CloseHandle, w.BOOL, handle)
        self._wait = bind(kernel.WaitForSingleObject, number, handle, number)
        subscribe = bind(
            api.EvtSubscribe,
            handle,
            handle,
            handle,
            w.LPCWSTR,
            w.LPCWSTR,
            handle,
            handle,
            handle,
            number,
        )
        self._next = bind(
            api.EvtNext,
            w.BOOL,
            handle,
            number,
            ptr(handle),
            number,
            number,
            ptr(number),
        )
        self._render = bind(
            api.EvtRender,
            w.BOOL,
            handle,
            handle,
            number,
            number,
            handle,
            ptr(number),
            ptr(number),
        )
        self._close = bind(api.EvtClose, w.BOOL, handle)
        self._signal = create(None, False, False, None)
        if not self._signal:
            raise c.WinError(c.get_last_error())
        # EvtSubscribeToFutureEvents | EvtSubscribeStrict
        self._sub = subscribe(
            None, self._signal, channel, query, None, None, None, 0x10001
        )
        if not self._sub:
            error = c.get_last_error()
            self.close()
            raise c.WinError(error)
        self._more = False

    def _xml(self, event):
        size = w.DWORD()
        count = w.DWORD()
        self._render(None, event, 1, 0, None, c.byref(size), c.byref(count))
        if c.get_last_error() != 122:
            raise c.WinError(c.get_last_error())
        if not 0 < size.value <= 131072:
            raise ValueError("Unexpected event size")
        buffer = c.create_unicode_buffer((size.value + 1) // 2)
        if not self._render(
            None, event, 1, c.sizeof(buffer), buffer, c.byref(size), c.byref(count)
        ):
            raise c.WinError(c.get_last_error())
        return buffer.value

    def read(self, limit: int) -> list[str]:
        if not self._more:
            status = self._wait(self._signal, 0)
            if status == 258:
                return []
            if status:
                raise c.WinError(c.get_last_error())
        records = []
        for _ in range(limit):
            event = w.HANDLE()
            count = w.DWORD()
            if not self._next(self._sub, 1, c.byref(event), 0, 0, c.byref(count)):
                error = c.get_last_error()
                if error in (259, 1460):
                    self._more = False
                    break
                raise c.WinError(error)
            try:
                records.append(self._xml(event))
            finally:
                self._close(event)
        self._more = len(records) == limit
        return records

    def close(self):
        if self._sub:
            self._close(self._sub)
            self._sub = None
        if self._signal:
            self._release(self._signal)
            self._signal = None
