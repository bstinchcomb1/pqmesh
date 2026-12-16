// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 The pqmesh Authors
//
// pqmesh menu-bar app: one status light, a Connected switch, and "Sign in"
// for the first enrolment (a join token or sign-in link copied to the
// clipboard, or the link the installer left). Everything else is the
// administrator's. It talks to the pqmesh service through its local API,
// whose token is readable by group admin.
//
// Build: swiftc -O -o pqmesh main.swift   (AppKit; macOS 12 or later)

import AppKit
import Foundation

struct Peer: Decodable {
    let name: String
    let overlay_ip: String
    let state: String
}

struct LoginInfo: Decodable { let url: String }

struct Status: Decodable {
    let state: String
    let name: String?
    let overlay_ip: String?
    let control_up: Bool
    let peers: [Peer]?
    let error: String?
    let login: LoginInfo?
    let login_link: String?
}

struct TokenFile: Decodable {
    let addr: String
    let token: String
}

enum APIError: LocalizedError {
    case message(String)
    var errorDescription: String? {
        switch self { case .message(let m): return m }
    }
}

/// The agent's local API (127.0.0.1, bearer token from a root:admin 0640 file).
final class API {
    static let tokenPath = "/var/run/pqmesh/localapi.json"
    private let session: URLSession = {
        let c = URLSessionConfiguration.ephemeral
        c.connectionProxyDictionary = [:] // never through a proxy
        c.timeoutIntervalForRequest = 120
        return URLSession(configuration: c)
    }()

    func call(_ method: String, _ path: String, _ body: [String: String]? = nil) throws -> Data {
        let raw: Data
        do {
            raw = try Data(contentsOf: URL(fileURLWithPath: API.tokenPath))
        } catch {
            if FileManager.default.fileExists(atPath: API.tokenPath) {
                throw APIError.message("only administrators of this Mac can control pqmesh")
            }
            throw APIError.message("the pqmesh service is not running")
        }
        let tf = try JSONDecoder().decode(TokenFile.self, from: raw)
        guard let url = URL(string: "http://\(tf.addr)/localapi/v1/\(path)") else {
            throw APIError.message("bad local API address")
        }
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.setValue("Bearer \(tf.token)", forHTTPHeaderField: "Authorization")
        if let body = body {
            req.httpBody = try JSONSerialization.data(withJSONObject: body)
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        let done = DispatchSemaphore(value: 0)
        var data: Data?, code = 0, failure: Error?
        session.dataTask(with: req) { d, r, e in
            data = d; failure = e; code = (r as? HTTPURLResponse)?.statusCode ?? 0
            done.signal()
        }.resume()
        done.wait()
        if let e = failure { throw APIError.message("the pqmesh service is not answering (\(e.localizedDescription))") }
        guard (200..<300).contains(code) else {
            let obj = (try? JSONSerialization.jsonObject(with: data ?? Data())) as? [String: Any]
            throw APIError.message(obj?["error"] as? String ?? "HTTP \(code)")
        }
        return data ?? Data()
    }

    func status() throws -> Status { try JSONDecoder().decode(Status.self, from: call("GET", "status")) }
}

final class App: NSObject, NSApplicationDelegate, NSMenuDelegate {
    let api = API()
    var item: NSStatusItem!
    var st: Status?
    var err: String?
    var busy = false
    var autoSignInTried = false
    var lastLight = ""

    func applicationDidFinishLaunching(_ n: Notification) {
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        let menu = NSMenu()
        menu.delegate = self
        item.menu = menu
        update()
        poll()
        Timer.scheduledTimer(withTimeInterval: 3, repeats: true) { [weak self] _ in self?.poll() }
    }

    func poll() {
        DispatchQueue.global(qos: .utility).async {
            var s: Status?, e: String?
            do { s = try self.api.status() } catch { e = error.localizedDescription }
            DispatchQueue.main.async {
                self.st = s; self.err = e
                self.update()
                // the installer left a sign-in link: start the sign-in once
                if let s = s, s.state == "needs-login", s.login == nil, s.login_link != nil, !self.autoSignInTried {
                    self.autoSignInTried = true
                    self.signIn(useStored: true)
                }
            }
        }
    }

    /// The light and the one-line summary.
    func look() -> (NSColor, String, String) {
        guard let s = st else { return (.systemGray, "off", err ?? "the pqmesh service is not running") }
        switch s.state {
        case "needs-login":
            return (.systemYellow, "wait", s.login != nil ? "finish signing in in your browser" : "not signed in")
        case "disconnected": return (.systemGray, "off", "disconnected")
        case "starting": return (.systemYellow, "wait", "starting")
        default: break
        }
        if let e = s.error, !e.isEmpty { return (.systemRed, "bad", e) }
        if !s.control_up { return (.systemYellow, "wait", "connecting") }
        return (.systemGreen, "on", "connected as \(s.name ?? "?") (\(s.overlay_ip ?? "?"))")
    }

    func update() {
        let (color, light, text) = look()
        if lastLight != "" && lastLight != "on" && light == "on" { NSSound(named: "Glass")?.play() }
        lastLight = light
        item.button?.image = dot(color)
        item.button?.toolTip = "pqmesh: " + text
    }

    func dot(_ color: NSColor) -> NSImage {
        let img = NSImage(size: NSSize(width: 18, height: 18), flipped: false) { r in
            let c = NSBezierPath(ovalIn: r.insetBy(dx: 4, dy: 4))
            color.setFill(); c.fill()
            color.shadow(withLevel: 0.35)?.setStroke(); c.lineWidth = 1; c.stroke()
            return true
        }
        img.isTemplate = false
        return img
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        let (_, _, text) = look()
        menu.addItem(withTitle: text, action: nil, keyEquivalent: "").isEnabled = false
        let enrolled = st != nil && st?.state != "needs-login"
        if let s = st, enrolled {
            let peers = s.peers ?? []
            let up = peers.filter { $0.state == "established" }.count
            menu.addItem(withTitle: "\(up) of \(peers.count) devices connected", action: nil, keyEquivalent: "").isEnabled = false
        }
        menu.addItem(.separator())
        if let s = st, enrolled {
            let t = menu.addItem(withTitle: "Connected", action: #selector(toggle), keyEquivalent: "")
            t.target = self
            t.state = s.state == "disconnected" ? .off : .on
            if let ip = s.overlay_ip {
                menu.addItem(withTitle: "Copy my address (\(ip))", action: #selector(copyIP), keyEquivalent: "").target = self
            }
        } else if st != nil {
            menu.addItem(withTitle: "Sign in (paste from clipboard)", action: #selector(signInClicked), keyEquivalent: "").target = self
        }
        menu.addItem(.separator())
        menu.addItem(withTitle: "pqmesh \(Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "")",
                     action: nil, keyEquivalent: "").isEnabled = false
        menu.addItem(withTitle: "Quit (stays connected)", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
    }

    func run(_ work: @escaping () throws -> String?) {
        guard !busy else { return }
        busy = true
        DispatchQueue.global(qos: .userInitiated).async {
            var msg: String?, failed = false
            do { msg = try work() } catch { msg = error.localizedDescription; failed = true }
            DispatchQueue.main.async {
                self.busy = false
                if let m = msg { self.alert(m, warning: failed) }
                self.poll()
            }
        }
    }

    func alert(_ text: String, warning: Bool) {
        NSApp.activate(ignoringOtherApps: true)
        let a = NSAlert()
        a.messageText = "pqmesh"
        a.informativeText = text
        a.alertStyle = warning ? .warning : .informational
        a.runModal()
    }

    @objc func toggle() {
        let down = st?.state == "disconnected"
        run { _ = try self.api.call("POST", down ? "connect" : "disconnect"); return nil }
    }

    @objc func copyIP() {
        guard let ip = st?.overlay_ip else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(ip, forType: .string)
    }

    @objc func signInClicked() { signIn(useStored: false) }

    /// Enrol with what the person copied, else the stored sign-in link.
    func signIn(useStored: Bool) {
        let text = useStored ? "" : (NSPasteboard.general.string(forType: .string) ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let stored = st?.login_link != nil
        if text.hasPrefix("pqj1.") {
            run {
                _ = try self.api.call("POST", "join", ["Token": text, "Name": ""])
                NSPasteboard.general.clearContents() // the token is secret
                return nil
            }
            return
        }
        let link: String
        if text.hasPrefix("pqml1.") { link = text } else if stored { link = "" } else {
            alert("Copy the join token or sign-in link your administrator sent you (it starts with pqj1. or pqml1.), then choose Sign in again.", warning: false)
            return
        }
        run {
            let d = try self.api.call("POST", "login", ["Link": link, "Name": ""])
            let obj = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any]
            if let u = obj?["url"] as? String, let url = URL(string: u) {
                DispatchQueue.main.async { NSWorkspace.shared.open(url) }
            }
            return nil
        }
    }
}

let app = NSApplication.shared
let delegate = App()
app.delegate = delegate
app.setActivationPolicy(.accessory)
app.run()
