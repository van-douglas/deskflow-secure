# SPDX-FileCopyrightText: (C) 2026 Deskflow Developers
# SPDX-License-Identifier: GPL-2.0-only WITH LicenseRef-OpenSSL-Exception
"""Minimal InputCapture v1 service for isolated-wayland.sh."""
import socket
from pathlib import Path

import dbus
import dbus.mainloop.glib
import dbus.service
from gi.repository import GLib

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


class Portal(dbus.service.Object):
    edge = None

    @dbus.service.method("org.freedesktop.DBus.Properties", in_signature="ss", out_signature="v")
    def Get(self, interface, prop):
        return dbus.UInt32(1)

    @dbus.service.method(CAPTURE, in_signature="sa{sv}", out_signature="o", sender_keyword="sender")
    def CreateSession(self, parent, options, sender):
        handle = f"{DESKTOP}/session/{sender[1:].replace('.', '_')}/{options['session_handle_token']}"
        return respond(sender, options, session_handle=dbus.ObjectPath(handle), capabilities=dbus.UInt32(3))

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
            signal(DESKTOP, CAPTURE, "Activated", sender, "oa{sv}", session, activation)
            Path("/tmp/right").touch()
        elif self.edge == (0, 830, 709, 830):
            Path("/tmp/bottom").touch()

    @dbus.service.method(CAPTURE, in_signature="oa{sv}", out_signature="")
    def Disable(self, session, options):
        Path("/tmp/disabled").touch()


dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
bus = dbus.SessionBus()
name = dbus.service.BusName("org.freedesktop.portal.Desktop", bus)
portal = Portal(bus, DESKTOP)
Path("/tmp/ready").touch()
GLib.MainLoop().run()
