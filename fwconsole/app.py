"""GTK4 / libadwaita front end."""
import difflib
import sys
import threading
import time

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib, Gtk  # noqa: E402

from . import apply as fwapply  # noqa: E402
from . import monitor, parse, rules, wg, wgmesh  # noqa: E402
from .hosts import HOSTS  # noqa: E402
from .rules import ACTIONS, PROTOS, Rule  # noqa: E402

POLL_SECONDS = 5
TRIAL_SECONDS = 75   # server-side auto-revert window for a trial apply


def bg(fn, cb=None):
    """Run fn in a worker thread; cb(result, exception) on the GTK main loop."""
    def work():
        try:
            res, exc = fn(), None
        except Exception as e:  # noqa: BLE001 - surfaced to the UI
            res, exc = None, e
        if cb:
            GLib.idle_add(lambda: (cb(res, exc), False)[1])
    threading.Thread(target=work, daemon=True).start()


def icon_button(icon, tip, cb):
    b = Gtk.Button(icon_name=icon, tooltip_text=tip, valign=Gtk.Align.CENTER)
    b.add_css_class("flat")
    b.connect("clicked", lambda *_: cb())
    return b


def value_row(title):
    row = Adw.ActionRow(title=title)
    lbl = Gtk.Label(xalign=1, wrap=True, selectable=True)
    lbl.add_css_class("numeric")
    row.add_suffix(lbl)
    return row, lbl


def set_status(lbl, text, level=""):
    lbl.set_text(text)
    for c in ("success", "warning", "error"):
        lbl.remove_css_class(c)
    if level:
        lbl.add_css_class(level)


def plain_row(title, subtitle="", suffix=None):
    row = Adw.ActionRow(title=title, subtitle=subtitle, use_markup=False)
    row.set_title_lines(0)
    row.set_subtitle_lines(0)
    if suffix is not None:
        lbl = Gtk.Label(label=str(suffix), valign=Gtk.Align.CENTER)
        lbl.add_css_class("numeric")
        row.add_suffix(lbl)
    return row


def replace_rows(group, old, new):
    for r in old:
        group.remove(r)
    for r in new:
        group.add(r)
    return new


def blocked_total(snap):
    """Packets that fell through to the end of the input chain (policy-drop counter) + invalid drops."""
    total = 0
    for c in snap.chains:
        if c.name == "input":
            for r in c.rules:
                if r.text.strip() in ("drop", "ct state invalid drop"):
                    total += r.packets
    return total


class HostModel:
    def __init__(self, host):
        self.host = host
        self.snap = None
        self.remote_text = ""
        self.draft = ""
        self.rules = []
        self.loaded = False
        self.busy = False
        self.polling = False
        self.updated = ""
        self.wg_conf = None      # (Interface, [Peer]) parsed from the host, or None
        self.wg_note = ""       # why wg_conf is None
        self.wg_loaded = False


# --------------------------------------------------------------------------- rule editor
class RuleDialog(Adw.Dialog):
    def __init__(self, rule, on_save):
        super().__init__(title="Edit rule" if rule else "Add rule", content_width=460)
        self._on_save = on_save
        rule = rule or Rule()
        self.iface = Adw.EntryRow(title="Interface (blank = any), e.g. wlan0")
        self.iface.set_text(rule.iface)
        self.proto = Adw.ComboRow(title="Protocol", model=Gtk.StringList.new(list(PROTOS)))
        self.proto.set_selected(PROTOS.index(rule.proto))
        self.port = Adw.EntryRow(title="Port(s): 22   80,443   8000-8100")
        self.port.set_text(rule.port)
        self.src = Adw.EntryRow(title="Source IP or network (blank = anywhere)")
        self.src.set_text(rule.src)
        self.action = Adw.ComboRow(title="Action", model=Gtk.StringList.new(list(ACTIONS)))
        self.action.set_selected(ACTIONS.index(rule.action))
        self.comment = Adw.EntryRow(title="Comment")
        self.comment.set_text(rule.comment)
        self.enabled = rule.enabled

        self.error = Gtk.Label(xalign=0, wrap=True, visible=False)
        self.error.add_css_class("error")

        group = Adw.PreferencesGroup()
        for w in (self.iface, self.proto, self.port, self.src, self.action, self.comment):
            group.add(w)
        page = Adw.PreferencesPage()
        page.add(group)
        eg = Adw.PreferencesGroup()
        eg.add(self.error)
        page.add(eg)

        header = Adw.HeaderBar(show_end_title_buttons=False, show_start_title_buttons=False)
        cancel = Gtk.Button(label="Cancel")
        cancel.connect("clicked", lambda *_: self.close())
        save = Gtk.Button(label="Save")
        save.add_css_class("suggested-action")
        save.connect("clicked", lambda *_: self._save())
        header.pack_start(cancel)
        header.pack_end(save)
        tv = Adw.ToolbarView()
        tv.add_top_bar(header)
        tv.set_content(page)
        self.set_child(tv)

    def _save(self):
        r = Rule(self.iface.get_text(), PROTOS[self.proto.get_selected()], self.port.get_text(),
                 self.src.get_text(), ACTIONS[self.action.get_selected()], self.comment.get_text(),
                 self.enabled)
        try:
            r = rules.validate(r)
            rules.to_nft(r)
        except ValueError as e:
            self.error.set_text(str(e))
            self.error.set_visible(True)
            return
        self._on_save(r)
        self.close()


class PeerDialog(Adw.Dialog):
    def __init__(self, peer, on_save):
        super().__init__(title="Edit peer" if peer else "Add peer", content_width=480)
        self._on_save = on_save
        peer = peer or wg.Peer("", "", "", "", 25)
        self.name = Adw.EntryRow(title="Name")
        self.name.set_text(peer.name)
        self.key = Adw.EntryRow(title="Peer public key (44 characters)")
        self.key.set_text(peer.pubkey)
        self.allowed = Adw.EntryRow(title="Allowed IPs, e.g. 10.99.0.9/32")
        self.allowed.set_text(peer.allowed)
        self.endpoint = Adw.EntryRow(title="Endpoint (optional), e.g. 192.168.1.17:51820")
        self.endpoint.set_text(peer.endpoint)
        self.keepalive = Adw.SpinRow.new_with_range(0, 600, 5)
        self.keepalive.set_title("Persistent keepalive (seconds, 0 = off)")
        self.keepalive.set_value(peer.keepalive)
        self._extra = peer.extra
        self.error = Gtk.Label(xalign=0, wrap=True, visible=False)
        self.error.add_css_class("error")
        group = Adw.PreferencesGroup()
        for w in (self.name, self.key, self.allowed, self.endpoint, self.keepalive):
            group.add(w)
        page = Adw.PreferencesPage()
        page.add(group)
        eg = Adw.PreferencesGroup()
        eg.add(self.error)
        page.add(eg)
        header = Adw.HeaderBar(show_end_title_buttons=False, show_start_title_buttons=False)
        cancel = Gtk.Button(label="Cancel")
        cancel.connect("clicked", lambda *_: self.close())
        save = Gtk.Button(label="Save")
        save.add_css_class("suggested-action")
        save.connect("clicked", lambda *_: self._save())
        header.pack_start(cancel)
        header.pack_end(save)
        tv = Adw.ToolbarView()
        tv.add_top_bar(header)
        tv.set_content(page)
        self.set_child(tv)

    def _save(self):
        try:
            p = wg.validate_peer(wg.Peer(self.name.get_text(), self.key.get_text(), self.allowed.get_text(),
                                         self.endpoint.get_text(), int(self.keepalive.get_value()), self._extra))
        except ValueError as e:
            self.error.set_text(str(e))
            self.error.set_visible(True)
            return
        self._on_save(p)
        self.close()


# --------------------------------------------------------------------------- host page
class HostPage(Gtk.Box):
    def __init__(self, win, model):
        super().__init__(orientation=Gtk.Orientation.VERTICAL)
        self.win, self.m = win, model
        self._syncing = False
        self._managed_rows, self._live_rows, self._top_rows = [], [], []
        self._recent_rows, self._listen_rows = [], []
        self._live_keys = None
        self._sigs = {}
        self._dlg = None

        self.banner = Adw.Banner(title="Unapplied changes", button_label="Review and apply…")
        self.banner.connect("button-clicked", lambda *_: self.review_apply())
        self.append(self.banner)

        self.stack = Adw.ViewStack(vexpand=True)
        sw = Adw.ViewSwitcher(stack=self.stack, policy=Adw.ViewSwitcherPolicy.WIDE, halign=Gtk.Align.CENTER,
                              margin_top=6, margin_bottom=6)
        self.append(sw)
        self.append(self.stack)
        self.stack.add_titled_with_icon(self._build_rules(), "rules", "Rules", "view-list-symbolic")
        self.stack.add_titled_with_icon(self._build_drops(), "drops", "Blocked", "action-unavailable-symbolic")
        self.stack.add_titled_with_icon(self._build_listen(), "listen", "Listening", "network-server-symbolic")
        self.stack.add_titled_with_icon(self._build_wg(), "wg", "WireGuard", "network-vpn-symbolic")
        self.stack.add_titled_with_icon(self._build_raw(), "raw", "Raw file", "text-x-generic-symbolic")
        self._wg_rows, self._wg_peer_rows = [], []

    # ---- builders
    def _build_rules(self):
        page = Adw.PreferencesPage()
        self.managed_group = Adw.PreferencesGroup(
            title="Your rules",
            description="Evaluated first, top to bottom, before the built-in rules. "
                        "Changes take effect only after Apply.")
        add = Gtk.Button(label="Add rule", valign=Gtk.Align.CENTER)
        add.add_css_class("suggested-action")
        add.connect("clicked", lambda *_: self.edit_rule(None))
        self.managed_group.set_header_suffix(add)
        self.add_btn = add
        self.managed_empty = Adw.ActionRow(title="No custom rules yet", sensitive=False)
        page.add(self.managed_group)
        self.live_group = Adw.PreferencesGroup(title="Live ruleset", description="Waiting for data…")
        page.add(self.live_group)
        return page

    def _build_drops(self):
        page = Adw.PreferencesPage()
        self.top_group = Adw.PreferencesGroup(
            title="Top blocked sources (last hour)",
            description="From the kernel log, which is rate-limited to 5 entries/min; counters on the Rules tab are exact.")
        self.recent_group = Adw.PreferencesGroup(title="Recent blocked connections")
        page.add(self.top_group)
        page.add(self.recent_group)
        return page

    def _build_listen(self):
        page = Adw.PreferencesPage()
        self.listen_group = Adw.PreferencesGroup(
            title="Listening sockets", description="Services accepting connections on this host.")
        page.add(self.listen_group)
        return page

    def _build_raw(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, margin_start=12, margin_end=12,
                      margin_bottom=12)
        bar = Gtk.Box(spacing=6)
        for label, cb in (("Reload from host", self.reload_remote), ("Load last backup", self.load_backup)):
            b = Gtk.Button(label=label)
            b.connect("clicked", lambda _b, cb=cb: cb())
            bar.append(b)
        self.dirty_lbl = Gtk.Label(hexpand=True, xalign=1)
        self.dirty_lbl.add_css_class("dim-label")
        bar.append(self.dirty_lbl)
        box.append(bar)
        self.buf = Gtk.TextBuffer()
        self.buf.connect("changed", self._raw_changed)
        tv = Gtk.TextView(buffer=self.buf, monospace=True, top_margin=8, bottom_margin=8, left_margin=8,
                          right_margin=8)
        sc = Gtk.ScrolledWindow(vexpand=True, child=tv)
        sc.add_css_class("card")
        box.append(sc)
        return box

    def _build_wg(self):
        page = Adw.PreferencesPage()
        self.wg_group = Adw.PreferencesGroup(
            title="Tunnel wg0", description="Waiting for data…")
        setup = Gtk.Button(label="Set up mesh…", valign=Gtk.Align.CENTER)
        setup.add_css_class("suggested-action")
        setup.connect("clicked", lambda *_: self.wg_setup())
        restart = Gtk.Button(label="Restart tunnel", valign=Gtk.Align.CENTER)
        restart.connect("clicked", lambda *_: self.wg_restart())
        box = Gtk.Box(spacing=6)
        box.append(restart)
        box.append(setup)
        self.wg_group.set_header_suffix(box)
        self.wg_setup_btn, self.wg_restart_btn = setup, restart
        self.wg_peers_group = Adw.PreferencesGroup(
            title="Peers", description="Changes here are written to the host immediately (wg0 carries no "
                                       "management traffic, so they cannot lock you out).")
        add = Gtk.Button(label="Add peer", valign=Gtk.Align.CENTER)
        add.connect("clicked", lambda *_: self.wg_edit_peer(None))
        self.wg_peers_group.set_header_suffix(add)
        self.wg_add_btn = add
        page.add(self.wg_group)
        page.add(self.wg_peers_group)
        return page

    # ---- wireguard
    def load_wg(self):
        def done(res, exc):
            self.m.wg_loaded = True
            if exc:
                self.m.wg_conf, self.m.wg_note = None, f"could not read {wg.CONF}: {exc}"
            elif res is None:
                self.m.wg_conf, self.m.wg_note = None, "No wg0.conf on this host yet."
            else:
                try:
                    self.m.wg_conf, self.m.wg_note = wg.parse_conf(res), ""
                except ValueError as e:
                    self.m.wg_conf, self.m.wg_note = None, f"Config can't be managed here: {e}"
            self.refresh_wg()
        bg(lambda: wg.read_conf(self.m.host.ssh), done)

    def _wg_write(self, iface, peers, msg):
        h = self.m.host
        try:
            text = wg.render_conf(iface, peers)
        except ValueError as e:
            self.win.toast(str(e))
            return
        self.wg_add_btn.set_sensitive(False)

        def done(_r, exc):
            self.wg_add_btn.set_sensitive(True)
            self.win.toast(f"{h.key}: {msg}" if not exc else f"{h.key}: WireGuard change failed: {exc}")
            self.load_wg()
            self.win.poll(self.m)
        bg(lambda: wg.install_conf(h.ssh, text), done)

    def wg_edit_peer(self, i):
        if not self.m.wg_conf:
            self.win.toast("Set up the mesh first (no usable wg0.conf on this host)")
            return
        iface, peers = self.m.wg_conf

        def save(p):
            new = list(peers)
            if i is None:
                new.append(p)
            else:
                new[i] = p
            self._wg_write(iface, new, "peer saved, tunnel restarted")
        self._dlg = PeerDialog(peers[i] if i is not None else None, save)
        self._dlg.present(self.win)

    def wg_delete_peer(self, i):
        iface, peers = self.m.wg_conf
        d = Adw.AlertDialog.new(f"Remove peer {peers[i].name}?", "It will no longer be able to reach this host over wg0.")
        d.add_response("cancel", "Cancel")
        d.add_response("remove", "Remove")
        d.set_response_appearance("remove", Adw.ResponseAppearance.DESTRUCTIVE)
        d.set_close_response("cancel")

        def resp(_d, r):
            if r == "remove":
                self._wg_write(iface, [p for j, p in enumerate(peers) if j != i], "peer removed")
        d.connect("response", resp)
        self._dlg = d
        d.present(self.win)

    def wg_restart(self):
        h = self.m.host
        bg(lambda: wg.restart(h.ssh),
           lambda _r, exc: (self.win.toast(f"{h.key}: tunnel restarted" if not exc else f"{h.key}: {exc}"),
                            self.win.poll(self.m))[0])

    def wg_setup(self):
        d = Adw.AlertDialog.new(
            "Set up the WireGuard mesh?",
            "Creates or repairs wg0 on every configured node (subnet, port and LAN endpoints come from the config). "
            "Keys are generated on each machine and never leave it. The firewall rules to allow it "
            "are added to this host's draft; review and apply them like any other change.")
        d.add_response("cancel", "Cancel")
        d.add_response("go", "Set up")
        d.set_response_appearance("go", Adw.ResponseAppearance.SUGGESTED)
        d.set_close_response("cancel")
        d.connect("response", lambda _d, r: self._wg_setup_run() if r == "go" else None)
        self._dlg = d
        d.present(self.win)

    def _wg_setup_run(self):
        self.wg_setup_btn.set_sensitive(False)

        def work():
            keys = wgmesh.collect_keys(lambda *_: None)
            for n in wgmesh.MANAGED:
                wg.install_conf(n.alias, wgmesh.conf_for(n, keys))
            return keys

        def done(_r, exc):
            self.wg_setup_btn.set_sensitive(True)
            if exc:
                self.win.toast(f"WireGuard setup failed: {exc}")
                return
            if rules.has_block(self.m.draft):
                new, added = wg.ensure_fw_rules(self.m.draft, wgmesh.PORT, wgmesh.LAN)
                if added:
                    self._set_draft(new)
                    self.win.toast("Mesh configured. Firewall rules added to the draft: review and apply")
                else:
                    self.win.toast("Mesh configured")
            else:
                self.win.toast("Mesh configured (no fw-console markers here, add the firewall rule yourself)")
            self.load_wg()
            self.win.poll(self.m)
        bg(work, done)

    def refresh_wg(self):
        snap = self.m.snap
        st = snap.wgs if snap and snap.ok else None
        if st is None:
            self.wg_group.set_description("Waiting for data…")
            return
        conf = self.m.wg_conf
        if not st.installed:
            desc = "WireGuard tools are not installed on this host (Set up mesh installs them)."
        elif st.up:
            fresh = st.fresh_peers()
            desc = f"Up · {st.address} · UDP {st.port} · {fresh}/{len(st.peers)} peers handshaking"
        else:
            desc = f"Down (service {st.service or '?'}, {st.enabled or '?'}). " + (self.m.wg_note or "")
        self.wg_group.set_description(desc)

        rows = []
        if st.pubkey:
            r = plain_row("Public key", st.pubkey)
            r.set_subtitle_selectable(True)
            r.add_suffix(icon_button("edit-copy-symbolic", "Copy public key",
                                     lambda k=st.pubkey: (self.get_clipboard().set(k),
                                                          self.win.toast("Public key copied"))[0]))
            rows.append(r)
        if self.m.wg_note and conf is None and st.up:
            rows.append(Adw.ActionRow(title=self.m.wg_note, sensitive=False))
        self._wg_rows = replace_rows(self.wg_group, self._wg_rows, rows)

        live = {p.pubkey: p for p in st.peers}
        confpeers = conf[1] if conf else []
        sig = ([(p.name, p.pubkey, p.allowed, p.endpoint) for p in confpeers],
               [(k, v.handshake // 5, v.rx, v.tx) for k, v in live.items()])
        if not self._sig("wgpeers", sig):
            return
        prow = []
        for i, p in enumerate(confpeers):
            lp = live.get(p.pubkey)
            if lp is None:
                sub, lvl = "not running", "dim-label"
            else:
                sub = (f"handshake {wg.human_age(lp.handshake)} · {parse.human_bytes(lp.rx)} in · "
                       f"{parse.human_bytes(lp.tx)} out")
                lvl = ""
            row = plain_row(f"{p.name}  ·  {p.allowed}", (p.endpoint + " · " if p.endpoint else "") + sub)
            if lvl:
                row.add_css_class(lvl)
            elif not lp.handshake or time.time() - lp.handshake > wg.HANDSHAKE_OK_SECONDS:
                row.add_css_class("warning")
            row.add_suffix(icon_button("document-edit-symbolic", "Edit", lambda i=i: self.wg_edit_peer(i)))
            row.add_suffix(icon_button("user-trash-symbolic", "Remove", lambda i=i: self.wg_delete_peer(i)))
            prow.append(row)
        if not prow:
            prow.append(Adw.ActionRow(title="No peers configured", sensitive=False))
        self._wg_peer_rows = replace_rows(self.wg_peers_group, self._wg_peer_rows, prow)

    # ---- draft / dirty handling
    def _set_draft(self, text, from_raw=False):
        self.m.draft = text
        if not from_raw:
            self._syncing = True
            self.buf.set_text(text)
            self._syncing = False
        self.m.rules = rules.parse_block(text)
        self.refresh_managed()
        self.refresh_dirty()

    def _raw_changed(self, buf):
        if self._syncing:
            return
        s, e = buf.get_bounds()
        self._set_draft(buf.get_text(s, e, False), from_raw=True)

    def refresh_dirty(self):
        dirty = self.m.loaded and self.m.draft != self.m.remote_text
        self.banner.set_revealed(dirty)
        self.dirty_lbl.set_text("Unapplied changes" if dirty else "Matches the host")
        has = rules.has_block(self.m.draft)
        self.add_btn.set_sensitive(has)

    def load_remote(self, force=False):
        def done(text, exc):
            if exc:
                self.win.toast(f"{self.m.host.key}: could not read ruleset: {exc}")
                return
            untouched = (not self.m.loaded) or self.m.draft == self.m.remote_text
            self.m.remote_text = text
            self.m.loaded = True
            if untouched or force:
                self._set_draft(text)
            else:
                self.refresh_dirty()
        bg(lambda: monitor.read_rules_file(self.m.host), done)

    def reload_remote(self):
        self.load_remote(force=True)

    def load_backup(self):
        def done(text, exc):
            if exc or not text:
                self.win.toast("No backup found on the host")
                return
            self._set_draft(text)
            self.win.toast("Loaded last backup into the draft; review and apply to restore it")
        bg(lambda: monitor.latest_backup(self.m.host), done)

    # ---- managed rules
    def refresh_managed(self):
        new = []
        if not rules.has_block(self.m.draft):
            new.append(Adw.ActionRow(
                title="This ruleset has no fw-console markers",
                subtitle="Managed rules are unavailable; use the Raw file tab or adopt the host (README).",
                sensitive=False))
        elif not self.m.rules:
            new.append(self.managed_empty)
        for i, r in enumerate(self.m.rules):
            row = plain_row(r.describe(), r.comment)
            if not r.enabled:
                row.add_css_class("dim-label")
            sw = Gtk.Switch(active=r.enabled, valign=Gtk.Align.CENTER, tooltip_text="Enabled")
            sw.connect("state-set", lambda _s, state, i=i: self._toggle(i, state) or False)
            row.add_suffix(sw)
            row.add_suffix(icon_button("go-up-symbolic", "Move up", lambda i=i: self._move(i, -1)))
            row.add_suffix(icon_button("go-down-symbolic", "Move down", lambda i=i: self._move(i, 1)))
            row.add_suffix(icon_button("document-edit-symbolic", "Edit", lambda i=i: self.edit_rule(i)))
            row.add_suffix(icon_button("user-trash-symbolic", "Delete", lambda i=i: self._delete(i)))
            new.append(row)
        self._managed_rows = replace_rows(self.managed_group, self._managed_rows, new)

    def _commit_rules(self, rs):
        try:
            self._set_draft(rules.replace_block(self.m.draft, rs))
        except ValueError as e:
            self.win.toast(str(e))

    def _toggle(self, i, state):
        if self.m.rules[i].enabled != state:
            rs = list(self.m.rules)
            rs[i].enabled = state
            GLib.idle_add(lambda: (self._commit_rules(rs), False)[1])

    def _move(self, i, d):
        j = i + d
        if 0 <= j < len(self.m.rules):
            rs = list(self.m.rules)
            rs[i], rs[j] = rs[j], rs[i]
            self._commit_rules(rs)

    def _delete(self, i):
        rs = list(self.m.rules)
        del rs[i]
        self._commit_rules(rs)

    def edit_rule(self, i):
        def save(r):
            rs = list(self.m.rules)
            if i is None:
                rs.append(r)
            else:
                rs[i] = r
            self._commit_rules(rs)
        self._dlg = RuleDialog(self.m.rules[i] if i is not None else None, save)
        self._dlg.present(self.win)

    # ---- apply flow
    def review_apply(self):
        if self.m.busy:
            return
        diff = "\n".join(difflib.unified_diff(self.m.remote_text.splitlines(), self.m.draft.splitlines(),
                                              "on host", "new", lineterm="", n=2)) or "(no textual changes)"
        tv = Gtk.TextView(editable=False, monospace=True, cursor_visible=False)
        tv.get_buffer().set_text(diff)
        sc = Gtk.ScrolledWindow(child=tv, min_content_height=220, min_content_width=520)
        sc.add_css_class("card")
        d = Adw.AlertDialog.new(
            f"Apply to {self.m.host.label}?",
            f"The rules are loaded live and checked with a fresh SSH connection. You then have "
            f"{TRIAL_SECONDS} s to confirm; otherwise the host reverts by itself.")
        d.set_extra_child(sc)
        d.add_response("cancel", "Cancel")
        d.add_response("apply", "Apply with auto-revert")
        d.set_response_appearance("apply", Adw.ResponseAppearance.SUGGESTED)
        d.set_default_response("cancel")
        d.set_close_response("cancel")
        d.connect("response", lambda _d, r: self._start_trial() if r == "apply" else None)
        self._dlg = d
        d.present(self.win)

    def _start_trial(self):
        h, text = self.m.host, self.m.draft
        self.m.busy = True
        self.banner.set_button_label("Applying…")
        self.banner.set_sensitive(False)
        t0 = time.monotonic()

        def work():
            fwapply.start_trial(h, text, TRIAL_SECONDS)
            return fwapply.verify(h)

        def done(ok, exc):
            if exc:
                self._finish(f"{h.key}: not applied: {exc}")
                return
            if not ok:
                bg(lambda: fwapply.rollback(h),
                   lambda *_: self._finish(f"{h.key}: new connection failed, rolled back"))
                return
            self._confirm(t0)
        bg(work, done)

    def _confirm(self, t0):
        h = self.m.host
        d = Adw.AlertDialog.new(f"Keep these rules on {h.key}?", "")
        d.add_response("revert", "Revert")
        d.add_response("keep", "Keep")
        d.set_response_appearance("keep", Adw.ResponseAppearance.SUGGESTED)
        d.set_default_response("revert")
        d.set_close_response("revert")
        state = {"over": False}

        def tick():
            left = int(TRIAL_SECONDS - (time.monotonic() - t0)) - 2
            if state["over"]:
                return False
            if left <= 0:
                state["over"] = True
                d.force_close()
                self._finish(f"{h.key}: timed out, host reverted to the previous rules")
                return False
            d.set_body(f"A fresh SSH connection to {h.key} works under the new rules.\n"
                       f"Reverting automatically in {left} s.")
            return True
        tick()
        GLib.timeout_add_seconds(1, tick)

        def resp(_d, r):
            if state["over"]:
                return
            state["over"] = True
            if r == "keep":
                def done(_res, exc):
                    if exc:
                        self._finish(f"{h.key}: commit failed: {exc}")
                    else:
                        self._finish(f"{h.key}: rules saved", reload=True)
                bg(lambda: fwapply.commit(h), done)
            else:
                bg(lambda: fwapply.rollback(h), lambda *_: self._finish(f"{h.key}: reverted"))
        d.connect("response", resp)
        self._dlg = d
        d.present(self.win)

    def _finish(self, msg, reload=False):
        self.m.busy = False
        self.banner.set_button_label("Review and apply…")
        self.banner.set_sensitive(True)
        self.win.toast(msg)
        self.win.poll(self.m)
        if reload:
            self.m.remote_text = self.m.draft
            self.refresh_dirty()
            self.load_remote()

    # ---- live data
    def _sig(self, key, value):
        if self._sigs.get(key) == value:
            return False
        self._sigs[key] = value
        return True

    def update(self, snap):
        if not snap.ok:
            self.live_group.set_description(f"Unreachable: {snap.error}")
            return
        self.refresh_wg()
        pol = " · ".join(f"{c.name} policy {c.policy}" for c in snap.chains if c.policy)
        self.live_group.set_description(pol or "Firewall table not loaded")

        keys = [(c.name, r.handle) for c in snap.chains for r in c.rules]
        flat = [(c.name, r) for c in snap.chains for r in c.rules]
        if keys != self._live_keys:
            rows = []
            for chain, r in flat:
                row = plain_row(r.text, chain)
                lbl = Gtk.Label(valign=Gtk.Align.CENTER)
                lbl.add_css_class("numeric")
                row.add_suffix(lbl)
                row._lbl = lbl
                rows.append(row)
            self._live_rows = replace_rows(self.live_group, self._live_rows, rows)
            self._live_keys = keys
        for row, (chain, r) in zip(self._live_rows, flat):
            row.set_subtitle(f"{chain} · {parse.human_bytes(r.bytes)}")
            row._lbl.set_text(f"{r.packets:,} pkts")
            (row.remove_css_class if r.packets else row.add_css_class)("dim-label")

        top = parse.top_sources(snap.drops)
        if self._sig("top", top):
            self._top_rows = replace_rows(self.top_group, self._top_rows,
                                          [plain_row(s, ports, f"{n}×") for s, n, ports in top]
                                          or [Adw.ActionRow(title="Nothing blocked in the last hour", sensitive=False)])
        recent = [(d.time, d.iface, d.src, d.proto, d.dport) for d in reversed(snap.drops[-40:])]
        if self._sig("recent", recent):
            self._recent_rows = replace_rows(
                self.recent_group, self._recent_rows,
                [plain_row(f"{src} → {proto}{'/' + dp if dp else ''}", f"{t} on {iface}")
                 for t, iface, src, proto, dp in recent]
                or [Adw.ActionRow(title="No recent blocks", sensitive=False)])

        ls = [(x.proto, x.bind, x.port, x.proc) for x in snap.listeners]
        if self._sig("listen", ls):
            def scope(b):
                if b.startswith("127.") or b == "::1":
                    return "localhost only"
                return "all interfaces" if b in ("0.0.0.0", "::", "*") else b
            self._listen_rows = replace_rows(
                self.listen_group, self._listen_rows,
                [plain_row(f"{p} {port}" + (f"  ·  {proc}" if proc else ""), bind, scope(bind))
                 for p, bind, port, proc in ls])


# --------------------------------------------------------------------------- overview
class Overview(Adw.PreferencesPage):
    def __init__(self, models):
        super().__init__()
        self.rows = {}
        for m in models:
            g = Adw.PreferencesGroup(title=m.host.label, description=f"ssh {m.host.ssh} · table inet {m.host.table}")
            r = {}
            for key, title in (("fw", "Firewall"), ("blocked", "Blocked packets since load"),
                               ("logged", "Logged blocks, last hour"), ("conns", "Established connections"),
                               ("load", "Load / uptime"), ("wg", "WireGuard"), ("trial", "Pending change")):
                row, lbl = value_row(title)
                g.add(row)
                r[key] = lbl
            self.rows[m.host.key] = r
            self.add(g)
        self.recent = Adw.PreferencesGroup(title="Latest blocked connections (both hosts)")
        self.add(self.recent)
        self._recent_rows = []

    def update(self, models):
        merged = []
        for m in models:
            r = self.rows[m.host.key]
            s = m.snap
            if s is None:
                set_status(r["fw"], "Checking…")
                continue
            if not s.ok:
                set_status(r["fw"], "Unreachable", "error")
                for k in ("blocked", "logged", "conns", "load", "wg", "trial"):
                    set_status(r[k], "—")
                continue
            active = s.service == "active" and s.table_loaded
            pol = next((c.policy for c in s.chains if c.name == "input"), "?")
            set_status(r["fw"], f"Active · {pol}" if active else
                       f"NOT ACTIVE (service {s.service or '?'}, table {'loaded' if s.table_loaded else 'missing'})",
                       "success" if active and pol == "drop" else "error")
            set_status(r["blocked"], f"{blocked_total(s):,}")
            set_status(r["logged"], f"{len(s.drops):,}")
            set_status(r["conns"], f"{s.established}")
            set_status(r["load"], f"{s.load} · up {s.uptime}")
            w = s.wgs
            if not w.installed:
                set_status(r["wg"], "Not installed")
            elif not w.up:
                set_status(r["wg"], "Down", "warning")
            else:
                f = w.fresh_peers()
                set_status(r["wg"], f"wg0 {w.address} · {f}/{len(w.peers)} peers",
                           "success" if w.peers and f == len(w.peers) else "warning")
            set_status(r["trial"], "Auto-revert armed" if s.rollback_pending else "None",
                       "warning" if s.rollback_pending else "")
            merged += [(d.time, m.host.key, d) for d in s.drops]
        merged.sort(key=lambda x: x[0], reverse=True)
        sig = [(t, k, d.src, d.dport) for t, k, d in merged[:10]]
        if sig != getattr(self, "_sig", None):
            self._sig = sig
            self._recent_rows = replace_rows(
                self.recent, self._recent_rows,
                [plain_row(f"{d.src} → {d.proto}{'/' + d.dport if d.dport else ''}", f"{t} · {k} on {d.iface}")
                 for t, k, d in merged[:10]] or [Adw.ActionRow(title="Nothing blocked recently", sensitive=False)])


# --------------------------------------------------------------------------- window / app
class Window(Adw.ApplicationWindow):
    def __init__(self, app):
        super().__init__(application=app, title="Firewall Console", default_width=1000, default_height=760)
        self.models = [HostModel(h) for h in HOSTS]
        self.stack = Adw.ViewStack()
        self.overview = Overview(self.models)
        self.stack.add_titled_with_icon(self.overview, "overview", "Overview", "go-home-symbolic")
        self.pages = {}
        for m in self.models:
            p = HostPage(self, m)
            self.pages[m.host.key] = p
            self.stack.add_titled_with_icon(p, m.host.key, m.host.key, "network-server-symbolic")

        header = Adw.HeaderBar()
        header.set_title_widget(Adw.ViewSwitcher(stack=self.stack, policy=Adw.ViewSwitcherPolicy.WIDE))
        self.spinner = Gtk.Spinner()
        header.pack_end(icon_button("view-refresh-symbolic", "Refresh now", self.poll_all))
        header.pack_end(self.spinner)
        self.toasts = Adw.ToastOverlay(child=self.stack)
        tv = Adw.ToolbarView()
        tv.add_top_bar(header)
        tv.set_content(self.toasts)
        self.set_content(tv)

        self.poll_all()
        GLib.timeout_add_seconds(POLL_SECONDS, lambda: (self.poll_all(), True)[1])

    def toast(self, msg):
        self.toasts.add_toast(Adw.Toast(title=msg, timeout=6))

    def poll_all(self):
        for m in self.models:
            self.poll(m)

    def poll(self, m):
        if m.polling:
            return
        m.polling = True
        self.spinner.start()

        def done(snap, exc):
            m.polling = False
            if not any(x.polling for x in self.models):
                self.spinner.stop()
            if exc:
                snap = monitor.Snapshot(error=str(exc))
            m.snap = snap
            m.updated = time.strftime("%H:%M:%S")
            if snap.ok and not m.loaded:
                self.pages[m.host.key].load_remote()
            if snap.ok and not m.wg_loaded:
                m.wg_loaded = True
                self.pages[m.host.key].load_wg()
            self.pages[m.host.key].update(snap)
            self.overview.update(self.models)
        bg(lambda: monitor.poll(m.host), done)


class App(Adw.Application):
    def __init__(self):
        super().__init__(application_id="io.github.mcintel.FwConsole")

    def do_activate(self):
        win = self.props.active_window or Window(self)
        win.present()


def main():
    return App().run(sys.argv)


if __name__ == "__main__":
    sys.exit(main())
