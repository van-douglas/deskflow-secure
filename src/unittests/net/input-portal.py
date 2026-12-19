# SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
# SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
"""Synthetic desktop and login services for isolated-wayland.sh."""
import os
import socket
from pathlib import Path

import dbus
import dbus.mainloop.glib
import dbus.service
from gi.repository import GLib

SHORTCUTS = "org.freedesktop.portal.GlobalShortcuts"
CLIPBOARD = "org.freedesktop.portal.Clipboard"
CAPTURE = "org.freedesktop.portal.InputCapture"
DESKTOP = "/org/freedesktop/portal/desktop"


def signal(path, interface, name, sender, signature, *args):
    message = dbus.lowlevel.SignalMessage(path, interface, name)
    message.set_destination(sender)
    message.append(*args, signature=signature)
    bus.send_message(message)


def respond(sender, options, **fields):
    path = f"{DESKTOP}/request/{sender[1:].replace('.', '_')}/{options['handle_token']}"
    GLib.idle_add(signal, path, "org.freedesktop.portal.Request", "Response", sender, "ua{sv}", 0, fields)
    return path


class Shortcuts(dbus.service.Object):
    @dbus.service.method(SHORTCUTS, in_signature="a{sv}", out_signature="o", sender_keyword="sender")
    def CreateSession(self, options, sender):
        handle = f"{DESKTOP}/session/{sender[1:].replace('.', '_')}/{options['session_handle_token']}"
        return respond(sender, options, session_handle=dbus.String(handle))

    @dbus.service.method(SHORTCUTS, in_signature="oa(sa{sv})sa{sv}", out_signature="o", sender_keyword="sender")
    def BindShortcuts(self, session, shortcuts, parent, options, sender):
        triggers = {str(props["preferred_trigger"]): key for key, props in shortcuts}
        if Path("/tmp/v2").exists():
            assert set(triggers) == {"CTRL+ALT+k", "SHIFT+CTRL+ALT+Escape"}
            Path("/tmp/bound").touch()

            def gesture():
                if Path("/tmp/send").exists() and not Path("/tmp/sent").exists():
                    Path("/tmp/sent").touch()
                    for action in ("Activated", "Activated", "Deactivated"):
                        signal(DESKTOP, SHORTCUTS, action, sender, "osta{sv}", session, triggers["CTRL+ALT+k"], 0, {})
                if Path("/tmp/stop").exists():
                    signal(DESKTOP, SHORTCUTS, "Activated", sender, "osta{sv}", session,
                           triggers["SHIFT+CTRL+ALT+Escape"], 0, {})
                    return False
                return True

            GLib.timeout_add(20, gesture)
        else:
            assert set(triggers) == {"SHIFT+CTRL+ALT+Escape"}
        assigned = [(key, {"trigger_description": trigger}) for trigger, key in triggers.items()]
        return respond(sender, options, shortcuts=dbus.Array(assigned, signature="(sa{sv})"))


class Portal(Shortcuts):
    edge = None

    @dbus.service.method("org.freedesktop.DBus.Properties", in_signature="ss", out_signature="v")
    def Get(self, interface, prop):
        return dbus.UInt32(2 if Path("/tmp/v2").exists() else 1)

    @dbus.service.method(CAPTURE, in_signature="a{sv}", out_signature="a{sv}", sender_keyword="sender")
    def CreateSession2(self, options, sender):
        handle = f"{DESKTOP}/session/{sender[1:].replace('.', '_')}/{options['session_handle_token']}"
        return {"session_handle": dbus.ObjectPath(handle)}

    @dbus.service.method(CLIPBOARD, in_signature="oa{sv}", out_signature="", async_callbacks=("done", "failed"))
    def RequestClipboard(self, session, options, done, failed):
        # A portal may dispatch Start on a different thread. Receiving
        # RequestClipboard first does not mean its work has finished.
        def finish():
            self.clipboard = session
            done()
            return False

        GLib.timeout_add(150, finish)

    @dbus.service.method(CAPTURE, in_signature="osa{sv}", out_signature="o", sender_keyword="sender")
    def Start(self, session, parent, options, sender):
        assert options["capabilities"] == 2 and getattr(self, "clipboard", None) == session
        return respond(sender, options, capabilities=dbus.UInt32(2), clipboard_enabled=dbus.Boolean(True))

    @dbus.service.method(CLIPBOARD, in_signature="os", out_signature="h")
    def SelectionRead(self, session, mime):
        with open("/tmp/reads", "a") as reads:
            reads.write("1")
        source, sink = os.pipe()
        os.write(sink, b"one item")
        os.close(sink)
        result = dbus.types.UnixFd(source)
        os.close(source)
        return result

    @dbus.service.method(CAPTURE, in_signature="sa{sv}", out_signature="o", sender_keyword="sender")
    def CreateSession(self, parent, options, sender):
        assert options["capabilities"] == 2  # mouse-only grant
        handle = f"{DESKTOP}/session/{sender[1:].replace('.', '_')}/{options['session_handle_token']}"
        return respond(sender, options, session_handle=dbus.ObjectPath(handle), capabilities=dbus.UInt32(2))

    @dbus.service.method(CAPTURE, in_signature="oa{sv}", out_signature="o", sender_keyword="sender")
    def GetZones(self, session, options, sender):
        zones = dbus.Array([(710, 830, 0, 0)], signature="(uuii)")
        return respond(sender, options, zone_set=dbus.UInt32(1), zones=zones)

    @dbus.service.method(CAPTURE, in_signature="oa{sv}", out_signature="h")
    def ConnectToEIS(self, session, options):
        # Keep the socket open without sending any physical input.
        self.peer, endpoint = socket.socketpair()
        GLib.idle_add(Path("/tmp/connected").touch)
        return dbus.types.UnixFd(endpoint.fileno())

    @dbus.service.method(CAPTURE, in_signature="oa{sv}aa{sv}u", out_signature="o", sender_keyword="sender")
    def SetPointerBarriers(self, session, options, barriers, zone_set, sender):
        assert len(barriers) == 1 and zone_set == 1
        self.edge = tuple(barriers[0]["position"])
        return respond(sender, options, failed_barriers=dbus.Array([], signature="u"))

    @dbus.service.method(CAPTURE, in_signature="oa{sv}", out_signature="", sender_keyword="sender")
    def Enable(self, session, options, sender):
        if self.edge == (710, 0, 710, 829):
            activation = {"activation_id": dbus.UInt32(1), "barrier_id": dbus.UInt32(1),
                          "cursor_position": dbus.Struct([710.0, 388.0], signature="dd")}
            def activate():
                if Path("/tmp/v2").exists() and not Path("/tmp/cross").exists():
                    return True
                signal(DESKTOP, CAPTURE, "Activated", sender, "oa{sv}", session, activation)
                return False

            if Path("/tmp/v2").exists():
                types = dbus.Array(["text/plain", "text/plain;charset=utf-8"], signature="s")
                signal(DESKTOP, CLIPBOARD, "SelectionOwnerChanged", sender, "oa{sv}", session, {"mime_types": types})
                Path("/tmp/selection").touch()
                GLib.timeout_add(20, activate)
            else:
                activate()
            Path("/tmp/right").touch()
        elif self.edge == (0, 830, 709, 830):
            Path("/tmp/bottom").touch()

    @dbus.service.method(CAPTURE, in_signature="oa{sv}", out_signature="")
    def Disable(self, session, options):
        Path("/tmp/disabled").touch()


LOGIN = "org.freedesktop.login1"
SESSION = "/org/freedesktop/login1/session/test"


class Login(dbus.service.Object):
    @dbus.service.method(LOGIN + ".Manager", in_signature="u", out_signature="o")
    def GetSessionByPID(self, pid):
        return dbus.ObjectPath(SESSION)


    @dbus.service.signal(LOGIN + ".Manager", signature="b")
    def PrepareForSleep(self, sleeping):
        pass

    @dbus.service.signal(LOGIN + ".Manager", signature="so")
    def SessionRemoved(self, session_id, path):
        pass


class Session(dbus.service.Object):
    @dbus.service.method("org.freedesktop.DBus.Properties", in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface):
        return {"Active": True, "LockedHint": False}

    @dbus.service.signal(LOGIN + ".Session", signature="")
    def Lock(self):
        pass


dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
bus = dbus.SessionBus()
login_name = dbus.service.BusName(LOGIN, bus)
login = Login(bus, "/org/freedesktop/login1")
session = Session(bus, SESSION)


def check_lock():
    request = Path("/tmp/interrupt")
    if request.exists():
        event = request.read_text()
        if event == "lock":
            session.Lock()
        elif event == "suspend":
            login.PrepareForSleep(True)
        elif event == "logout":
            login.SessionRemoved("test", dbus.ObjectPath(SESSION))
        else:
            return True
        request.unlink()
    return True


GLib.timeout_add(20, check_lock)
name = dbus.service.BusName("org.freedesktop.portal.Desktop", bus)
portal = Portal(bus, DESKTOP)
Path("/tmp/ready").touch()
GLib.MainLoop().run()
