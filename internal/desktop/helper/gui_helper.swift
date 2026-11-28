import Foundation
import AppKit
import CoreGraphics
import ApplicationServices

enum HelperError: Error, CustomStringConvertible {
    case usage(String)
    case runtime(String)

    var description: String {
        switch self {
        case .usage(let msg):
            return msg
        case .runtime(let msg):
            return msg
        }
    }
}

struct StatusOutput: Encodable {
    let screen_locked: Bool
    let accessibility_granted: Bool
    let screen_recording_granted: Bool
}

struct BoundsOutput: Encodable {
    let x: Double
    let y: Double
    let width: Double
    let height: Double
}

struct WindowOutput: Encodable {
    let window_id: Int
    let pid: Int
    let app_name: String
    let bundle_id: String?
    let title: String
    let bounds: BoundsOutput
    let layer: Int
    let is_on_screen: Bool
}

struct UITreeRequest: Decodable {
    let pid: Int?
    let bundle_id: String?
    let app_name: String?
    let max_depth: Int?
    let max_nodes: Int?
}

struct UINodeOutput: Encodable {
    let role: String
    let title: String?
    let label: String?
    let value: String?
    let identifier: String?
    let enabled: Bool
    let bounds: BoundsOutput?
    let children: [UINodeOutput]?
}

struct UITreeResponse: Encodable {
    let pid: Int
    let app_name: String?
    let bundle_id: String?
    let node_count: Int
    let truncated: Bool
    let root: UINodeOutput?
}

struct AppRequest: Decodable {
    let action: String
    let pid: Int?
    let bundle_id: String?
    let app_name: String?
}

struct InputRequest: Decodable {
    let action: String
    let x: Double?
    let y: Double?
    let to_x: Double?
    let to_y: Double?
    let delta_x: Double?
    let delta_y: Double?
    let text: String?
    let keys: [String]?
    let duration_ms: Int?
}

struct ControlResponse: Encodable {
    let action: String
    let ok: Bool
    let message: String?
}

func writeJSON<T: Encodable>(_ value: T) throws {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    let data = try encoder.encode(value)
    FileHandle.standardOutput.write(data)
    if let newline = "\n".data(using: .utf8) {
        FileHandle.standardOutput.write(newline)
    }
}

func writeStderr(_ message: String) {
    if let data = (message + "\n").data(using: .utf8) {
        FileHandle.standardError.write(data)
    }
}

func readPayloadData(args: [String]) throws -> Data {
    if let idx = args.firstIndex(of: "--input") {
        let pathIdx = idx + 1
        guard pathIdx < args.count else {
            throw HelperError.usage("missing file path after --input")
        }
        return try Data(contentsOf: URL(fileURLWithPath: args[pathIdx]))
    }
    return FileHandle.standardInput.readDataToEndOfFile()
}

func decodePayload<T: Decodable>(_ type: T.Type, args: [String]) throws -> T {
    let data = try readPayloadData(args: args)
    guard !data.isEmpty else {
        throw HelperError.usage("expected JSON payload on stdin or via --input")
    }
    return try JSONDecoder().decode(T.self, from: data)
}

func isScreenLocked() -> Bool {
    guard let dict = CGSessionCopyCurrentDictionary() as? [String: Any] else {
        return false
    }
    if let locked = dict["CGSSessionScreenIsLocked"] as? Bool {
        return locked
    }
    if let num = dict["CGSSessionScreenIsLocked"] as? NSNumber {
        return num.boolValue
    }
    return false
}

func isScreenRecordingGranted() -> Bool {
    if #available(macOS 10.15, *) {
        return CGPreflightScreenCaptureAccess()
    }
    return true
}

func handleStatus() throws {
    let out = StatusOutput(
        screen_locked: isScreenLocked(),
        accessibility_granted: AXIsProcessTrusted(),
        screen_recording_granted: isScreenRecordingGranted()
    )
    try writeJSON(out)
}

func handleWindows() throws {
    let options: CGWindowListOption = [.optionOnScreenOnly, .excludeDesktopElements]
    guard let rawList = CGWindowListCopyWindowInfo(options, kCGNullWindowID) as? [[String: Any]] else {
        try writeJSON([WindowOutput]())
        return
    }

    var bundleCache: [Int: String?] = [:]
    var windows: [WindowOutput] = []
    windows.reserveCapacity(rawList.count)

    for info in rawList {
        let windowID = (info[kCGWindowNumber as String] as? NSNumber)?.intValue ?? 0
        if windowID <= 0 {
            continue
        }
        let pid = (info[kCGWindowOwnerPID as String] as? NSNumber)?.intValue ?? 0
        let appName = (info[kCGWindowOwnerName as String] as? String) ?? ""
        let title = (info[kCGWindowName as String] as? String) ?? ""
        let layer = (info[kCGWindowLayer as String] as? NSNumber)?.intValue ?? 0
        let isOnScreen = (info[kCGWindowIsOnscreen as String] as? Bool)
            ?? ((info[kCGWindowIsOnscreen as String] as? NSNumber)?.boolValue ?? true)

        var bundleID: String?
        if let validPID = asValidPID(pid) {
            if let cached = bundleCache[pid] {
                bundleID = cached
            } else {
                let resolved = NSRunningApplication(processIdentifier: validPID)?.bundleIdentifier
                bundleCache[pid] = resolved
                bundleID = resolved
            }
        }

        var bounds = BoundsOutput(x: 0, y: 0, width: 0, height: 0)
        if let boundsDict = info[kCGWindowBounds as String] as? NSDictionary {
            var rect = CGRect.zero
            if CGRectMakeWithDictionaryRepresentation(boundsDict as CFDictionary, &rect) {
                bounds = BoundsOutput(
                    x: Double(rect.origin.x),
                    y: Double(rect.origin.y),
                    width: Double(rect.size.width),
                    height: Double(rect.size.height)
                )
            }
        }

        windows.append(WindowOutput(
            window_id: windowID,
            pid: pid,
            app_name: appName,
            bundle_id: bundleID,
            title: title,
            bounds: bounds,
            layer: layer,
            is_on_screen: isOnScreen
        ))
    }

    try writeJSON(windows)
}

func asValidPID(_ raw: Int?) -> pid_t? {
    guard let p = raw, p > 0, p <= Int(Int32.max) else {
        return nil
    }
    return pid_t(p)
}

func resolveRunningApp(pid: Int?, bundleID: String?, appName: String?) -> NSRunningApplication? {
    if let validPID = asValidPID(pid) {
        return NSRunningApplication(processIdentifier: validPID)
    }
    if let bid = bundleID, !bid.isEmpty {
        if let match = NSRunningApplication.runningApplications(withBundleIdentifier: bid).first {
            return match
        }
    }
    if let name = appName, !name.isEmpty {
        for app in NSWorkspace.shared.runningApplications {
            if let localized = app.localizedName,
               localized.caseInsensitiveCompare(name) == .orderedSame {
                return app
            }
        }
    }
    return nil
}

func axString(_ elem: AXUIElement, _ attr: String) -> String? {
    var ref: CFTypeRef?
    guard AXUIElementCopyAttributeValue(elem, attr as CFString, &ref) == .success,
          let val = ref else {
        return nil
    }
    if let s = val as? String {
        return s.isEmpty ? nil : s
    }
    if let attrStr = val as? NSAttributedString {
        let s = attrStr.string
        return s.isEmpty ? nil : s
    }
    if let num = val as? NSNumber {
        return num.stringValue
    }
    return nil
}

func axValueString(_ elem: AXUIElement) -> String? {
    var ref: CFTypeRef?
    guard AXUIElementCopyAttributeValue(elem, kAXValueAttribute as CFString, &ref) == .success,
          let val = ref else {
        return nil
    }
    let raw: String
    if let s = val as? String {
        raw = s
    } else if let attrStr = val as? NSAttributedString {
        raw = attrStr.string
    } else if let num = val as? NSNumber {
        if CFGetTypeID(num) == CFBooleanGetTypeID() {
            raw = num.boolValue ? "true" : "false"
        } else {
            raw = num.stringValue
        }
    } else {
        return nil
    }
    if raw.isEmpty {
        return nil
    }
    if raw.count > 512 {
        return String(raw.prefix(512))
    }
    return raw
}

func axBool(_ elem: AXUIElement, _ attr: String, defaultValue: Bool) -> Bool {
    var ref: CFTypeRef?
    guard AXUIElementCopyAttributeValue(elem, attr as CFString, &ref) == .success,
          let val = ref else {
        return defaultValue
    }
    if let b = val as? Bool {
        return b
    }
    if let num = val as? NSNumber {
        return num.boolValue
    }
    return defaultValue
}

func axBounds(_ elem: AXUIElement) -> BoundsOutput? {
    var posRef: CFTypeRef?
    var sizeRef: CFTypeRef?
    guard AXUIElementCopyAttributeValue(elem, kAXPositionAttribute as CFString, &posRef) == .success,
          AXUIElementCopyAttributeValue(elem, kAXSizeAttribute as CFString, &sizeRef) == .success,
          let posVal = posRef,
          let sizeVal = sizeRef,
          CFGetTypeID(posVal) == AXValueGetTypeID(),
          CFGetTypeID(sizeVal) == AXValueGetTypeID() else {
        return nil
    }
    var point = CGPoint.zero
    var size = CGSize.zero
    let axPos = unsafeBitCast(posVal, to: AXValue.self)
    let axSize = unsafeBitCast(sizeVal, to: AXValue.self)
    guard AXValueGetValue(axPos, .cgPoint, &point),
          AXValueGetValue(axSize, .cgSize, &size) else {
        return nil
    }
    return BoundsOutput(
        x: Double(point.x),
        y: Double(point.y),
        width: Double(size.width),
        height: Double(size.height)
    )
}

func axChildren(_ elem: AXUIElement) -> [AXUIElement]? {
    var ref: CFTypeRef?
    guard AXUIElementCopyAttributeValue(elem, kAXChildrenAttribute as CFString, &ref) == .success,
          let arr = ref as? [AnyObject] else {
        return nil
    }
    var out: [AXUIElement] = []
    out.reserveCapacity(arr.count)
    for item in arr {
        if CFGetTypeID(item) == AXUIElementGetTypeID() {
            out.append(unsafeBitCast(item, to: AXUIElement.self))
        }
    }
    return out
}

func buildUINode(
    elem: AXUIElement,
    depth: Int,
    maxDepth: Int,
    maxNodes: Int,
    nodeCount: inout Int,
    truncated: inout Bool
) -> UINodeOutput? {
    if nodeCount >= maxNodes {
        truncated = true
        return nil
    }
    nodeCount += 1

    let role = axString(elem, kAXRoleAttribute) ?? "AXUnknown"
    let title = axString(elem, kAXTitleAttribute)
    let label = axString(elem, kAXDescriptionAttribute)
    let value = axValueString(elem)
    let identifier = axString(elem, kAXIdentifierAttribute)
    let enabled = axBool(elem, kAXEnabledAttribute, defaultValue: true)
    let bounds = axBounds(elem)

    var childrenOut: [UINodeOutput]?
    if let rawChildren = axChildren(elem), !rawChildren.isEmpty {
        if depth >= maxDepth {
            truncated = true
        } else {
            var built: [UINodeOutput] = []
            for child in rawChildren {
                if nodeCount >= maxNodes {
                    truncated = true
                    break
                }
                if let childNode = buildUINode(
                    elem: child,
                    depth: depth + 1,
                    maxDepth: maxDepth,
                    maxNodes: maxNodes,
                    nodeCount: &nodeCount,
                    truncated: &truncated
                ) {
                    built.append(childNode)
                }
            }
            if !built.isEmpty {
                childrenOut = built
            }
        }
    }

    return UINodeOutput(
        role: role,
        title: title,
        label: label,
        value: value,
        identifier: identifier,
        enabled: enabled,
        bounds: bounds,
        children: childrenOut
    )
}

func clamp(_ value: Int, min minVal: Int, max maxVal: Int) -> Int {
    if value < minVal { return minVal }
    if value > maxVal { return maxVal }
    return value
}

func handleUITree(args: [String]) throws {
    let req = try decodePayload(UITreeRequest.self, args: args)

    var targetPID = 0
    var runningApp: NSRunningApplication?
    if let rawPID = req.pid, rawPID != 0 {
        guard let validPID = asValidPID(rawPID) else {
            throw HelperError.usage("pid must be between 1 and \(Int32.max)")
        }
        targetPID = Int(validPID)
        runningApp = NSRunningApplication(processIdentifier: validPID)
    } else {
        runningApp = resolveRunningApp(pid: nil, bundleID: req.bundle_id, appName: req.app_name)
        if let app = runningApp {
            targetPID = Int(app.processIdentifier)
        }
    }

    guard let finalPID = asValidPID(targetPID) else {
        throw HelperError.runtime("could not resolve valid target pid for ui-tree")
    }

    let maxDepth = clamp(req.max_depth ?? 6, min: 1, max: 12)
    let maxNodes = clamp(req.max_nodes ?? 200, min: 1, max: 500)

    let appElem = AXUIElementCreateApplication(finalPID)
    var rootRoleRef: CFTypeRef?
    let rootErr = AXUIElementCopyAttributeValue(appElem, kAXRoleAttribute as CFString, &rootRoleRef)
    if rootErr == .apiDisabled {
        throw HelperError.runtime("macOS Accessibility permission is disabled for this process")
    }
    if rootErr == .cannotComplete || rootErr == .invalidUIElement {
        throw HelperError.runtime("failed to query accessibility tree for pid \(targetPID) (ax error \(rootErr.rawValue))")
    }

    var nodeCount = 0
    var truncated = false
    let root = buildUINode(
        elem: appElem,
        depth: 0,
        maxDepth: maxDepth,
        maxNodes: maxNodes,
        nodeCount: &nodeCount,
        truncated: &truncated
    )

    let resp = UITreeResponse(
        pid: targetPID,
        app_name: runningApp?.localizedName ?? req.app_name,
        bundle_id: runningApp?.bundleIdentifier ?? req.bundle_id,
        node_count: nodeCount,
        truncated: truncated,
        root: root
    )
    try writeJSON(resp)
}

func handleApp(args: [String]) throws {
    let req = try decodePayload(AppRequest.self, args: args)
    switch req.action {
    case "activate":
        if let rawPID = req.pid, rawPID != 0, asValidPID(rawPID) == nil {
            throw HelperError.usage("pid must be between 1 and \(Int32.max)")
        }
        guard let app = resolveRunningApp(pid: req.pid, bundleID: req.bundle_id, appName: req.app_name) else {
            throw HelperError.runtime("no running application matched activate target")
        }
        let ok: Bool
        if #available(macOS 14.0, *) {
            ok = app.activate()
        } else {
            ok = app.activate(options: [.activateIgnoringOtherApps])
        }
        guard ok else {
            throw HelperError.runtime("failed to activate application pid \(app.processIdentifier)")
        }
        try writeJSON(ControlResponse(
            action: "activate",
            ok: true,
            message: "activated \(app.localizedName ?? String(app.processIdentifier))"
        ))

    case "launch":
        var openArgs: [String] = []
        if let bid = req.bundle_id, !bid.isEmpty {
            openArgs = ["-b", bid]
        } else if let name = req.app_name, !name.isEmpty {
            openArgs = ["-a", name]
        } else {
            throw HelperError.usage("launch requires bundle_id or app_name")
        }

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        proc.arguments = openArgs
        let stderrPipe = Pipe()
        proc.standardError = stderrPipe
        proc.standardOutput = FileHandle.nullDevice
        try proc.run()
        proc.waitUntilExit()
        if proc.terminationStatus != 0 {
            let errData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
            let errText = String(data: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            throw HelperError.runtime("open failed with status \(proc.terminationStatus): \(errText)")
        }
        try writeJSON(ControlResponse(
            action: "launch",
            ok: true,
            message: "launched \(req.bundle_id ?? req.app_name ?? "")"
        ))

    case "quit":
        var targets: [NSRunningApplication] = []
        if let rawPID = req.pid, rawPID != 0 {
            guard let validPID = asValidPID(rawPID) else {
                throw HelperError.usage("pid must be between 1 and \(Int32.max)")
            }
            if let app = NSRunningApplication(processIdentifier: validPID) {
                targets = [app]
            }
        } else if let bid = req.bundle_id, !bid.isEmpty {
            targets = NSRunningApplication.runningApplications(withBundleIdentifier: bid)
        } else if let name = req.app_name, !name.isEmpty {
            targets = NSWorkspace.shared.runningApplications.filter {
                $0.localizedName?.caseInsensitiveCompare(name) == .orderedSame
            }
        }
        guard !targets.isEmpty else {
            throw HelperError.runtime("no running application matched quit target")
        }
        for app in targets {
            if !app.terminate() {
                throw HelperError.runtime("failed to terminate application pid \(app.processIdentifier)")
            }
        }
        try writeJSON(ControlResponse(
            action: "quit",
            ok: true,
            message: "terminated \(targets.count) process(es)"
        ))

    default:
        throw HelperError.usage("unsupported app action: \(req.action)")
    }
}

func postMouseEvent(
    source: CGEventSource,
    type: CGEventType,
    point: CGPoint,
    button: CGMouseButton,
    clickState: Int64? = nil
) throws {
    guard let event = CGEvent(mouseEventSource: source, mouseType: type, mouseCursorPosition: point, mouseButton: button) else {
        throw HelperError.runtime("failed to create CGEvent for mouse action")
    }
    if let state = clickState {
        event.setIntegerValueField(.mouseEventClickState, value: state)
    }
    event.post(tap: .cghidEventTap)
}

func postUnicodeSegment(_ segment: String, source: CGEventSource) throws {
    let utf16 = Array(segment.utf16)
    var index = 0
    let maxChunk = 16

    while index < utf16.count {
        var end = min(index + maxChunk, utf16.count)
        if end < utf16.count && end > index + 1 {
            let lastUnit = utf16[end - 1]
            if lastUnit >= 0xD800 && lastUnit <= 0xDBFF {
                end -= 1
            }
        }
        let chunk = Array(utf16[index..<end])
        guard let down = CGEvent(keyboardEventSource: source, virtualKey: 0, keyDown: true),
              let up = CGEvent(keyboardEventSource: source, virtualKey: 0, keyDown: false) else {
            throw HelperError.runtime("failed to create CGEvent for unicode typing")
        }
        chunk.withUnsafeBufferPointer { buf in
            guard let base = buf.baseAddress else { return }
            // Calls CoreGraphics CGEventKeyboardSetUnicodeString via Swift overlay.
            down.keyboardSetUnicodeString(stringLength: buf.count, unicodeString: base)
            up.keyboardSetUnicodeString(stringLength: buf.count, unicodeString: base)
        }
        down.post(tap: .cghidEventTap)
        up.post(tap: .cghidEventTap)
        usleep(2_000)
        index = end
    }
}

func postKeyPress(source: CGEventSource, keyCode: CGKeyCode, flags: CGEventFlags = []) throws {
    guard let down = CGEvent(keyboardEventSource: source, virtualKey: keyCode, keyDown: true),
          let up = CGEvent(keyboardEventSource: source, virtualKey: keyCode, keyDown: false) else {
        throw HelperError.runtime("failed to create CGEvent for virtual key \(keyCode)")
    }
    down.flags = flags
    up.flags = flags
    down.post(tap: .cghidEventTap)
    usleep(8_000)
    up.post(tap: .cghidEventTap)
}

let virtualKeyMap: [String: CGKeyCode] = [
    "a": 0x00, "s": 0x01, "d": 0x02, "f": 0x03, "h": 0x04, "g": 0x05,
    "z": 0x06, "x": 0x07, "c": 0x08, "v": 0x09, "b": 0x0B, "q": 0x0C,
    "w": 0x0D, "e": 0x0E, "r": 0x0F, "y": 0x10, "t": 0x11, "1": 0x12,
    "2": 0x13, "3": 0x14, "4": 0x15, "6": 0x16, "5": 0x17, "=": 0x18,
    "9": 0x19, "7": 0x1A, "-": 0x1B, "8": 0x1C, "0": 0x1D, "]": 0x1E,
    "o": 0x1F, "u": 0x20, "[": 0x21, "i": 0x22, "p": 0x23, "return": 0x24,
    "enter": 0x24, "l": 0x25, "j": 0x26, "'": 0x27, "k": 0x28, ";": 0x29,
    "\\": 0x2A, ",": 0x2B, "/": 0x2C, "n": 0x2D, "m": 0x2E, ".": 0x2F,
    "tab": 0x30, "space": 0x31, "`": 0x32, "delete": 0x33, "backspace": 0x33,
    "escape": 0x35, "esc": 0x35,
    "f1": 0x7A, "f2": 0x78, "f3": 0x63, "f4": 0x76, "f5": 0x60, "f6": 0x61,
    "f7": 0x62, "f8": 0x64, "f9": 0x65, "f10": 0x6D, "f11": 0x67, "f12": 0x6F,
    "home": 0x73, "pageup": 0x74, "forwarddelete": 0x75, "end": 0x77,
    "pagedown": 0x79, "left": 0x7B, "right": 0x7C, "down": 0x7D, "up": 0x7E
]

func handleInput(args: [String]) throws {
    let req = try decodePayload(InputRequest.self, args: args)
    guard let source = CGEventSource(stateID: .hidSystemState) else {
        throw HelperError.runtime("failed to initialize CGEventSource")
    }

    switch req.action {
    case "click":
        guard let x = req.x, let y = req.y else {
            throw HelperError.usage("click requires x and y")
        }
        let pt = CGPoint(x: x, y: y)
        try postMouseEvent(source: source, type: .mouseMoved, point: pt, button: .left)
        usleep(8_000)
        try postMouseEvent(source: source, type: .leftMouseDown, point: pt, button: .left, clickState: 1)
        usleep(8_000)
        try postMouseEvent(source: source, type: .leftMouseUp, point: pt, button: .left, clickState: 1)

    case "double_click":
        guard let x = req.x, let y = req.y else {
            throw HelperError.usage("double_click requires x and y")
        }
        let pt = CGPoint(x: x, y: y)
        try postMouseEvent(source: source, type: .mouseMoved, point: pt, button: .left)
        usleep(8_000)
        try postMouseEvent(source: source, type: .leftMouseDown, point: pt, button: .left, clickState: 1)
        usleep(6_000)
        try postMouseEvent(source: source, type: .leftMouseUp, point: pt, button: .left, clickState: 1)
        usleep(12_000)
        try postMouseEvent(source: source, type: .leftMouseDown, point: pt, button: .left, clickState: 2)
        usleep(6_000)
        try postMouseEvent(source: source, type: .leftMouseUp, point: pt, button: .left, clickState: 2)

    case "right_click":
        guard let x = req.x, let y = req.y else {
            throw HelperError.usage("right_click requires x and y")
        }
        let pt = CGPoint(x: x, y: y)
        try postMouseEvent(source: source, type: .mouseMoved, point: pt, button: .right)
        usleep(8_000)
        try postMouseEvent(source: source, type: .rightMouseDown, point: pt, button: .right, clickState: 1)
        usleep(8_000)
        try postMouseEvent(source: source, type: .rightMouseUp, point: pt, button: .right, clickState: 1)

    case "move":
        guard let x = req.x, let y = req.y else {
            throw HelperError.usage("move requires x and y")
        }
        try postMouseEvent(source: source, type: .mouseMoved, point: CGPoint(x: x, y: y), button: .left)

    case "drag":
        guard let x = req.x, let y = req.y, let toX = req.to_x, let toY = req.to_y else {
            throw HelperError.usage("drag requires x, y, to_x, and to_y")
        }
        let start = CGPoint(x: x, y: y)
        let end = CGPoint(x: toX, y: toY)
        let durationMs = max(50, min(30_000, req.duration_ms ?? 200))
        let steps = max(5, min(60, durationMs / 16))
        let stepSleepUs = UInt32((durationMs * 1000) / steps)

        try postMouseEvent(source: source, type: .mouseMoved, point: start, button: .left)
        usleep(8_000)
        try postMouseEvent(source: source, type: .leftMouseDown, point: start, button: .left, clickState: 1)
        for i in 1...steps {
            let t = Double(i) / Double(steps)
            let cur = CGPoint(x: x + (toX - x) * t, y: y + (toY - y) * t)
            try postMouseEvent(source: source, type: .leftMouseDragged, point: cur, button: .left)
            usleep(stepSleepUs)
        }
        try postMouseEvent(source: source, type: .leftMouseUp, point: end, button: .left, clickState: 1)

    case "scroll":
        if let x = req.x, let y = req.y {
            try postMouseEvent(source: source, type: .mouseMoved, point: CGPoint(x: x, y: y), button: .left)
            usleep(6_000)
        }
        let clampedDX = max(-100_000.0, min(100_000.0, req.delta_x ?? 0))
        let clampedDY = max(-100_000.0, min(100_000.0, req.delta_y ?? 0))
        let dx = Int32(clampedDX.rounded())
        let dy = Int32(clampedDY.rounded())
        guard let event = CGEvent(
            scrollWheelEvent2Source: source,
            units: .pixel,
            wheelCount: 2,
            wheel1: dy,
            wheel2: dx,
            wheel3: 0
        ) else {
            throw HelperError.runtime("failed to create CGEvent for scroll")
        }
        event.post(tap: .cghidEventTap)

    case "type":
        guard let text = req.text, !text.isEmpty else {
            throw HelperError.usage("type requires non-empty text")
        }
        var buffer = ""
        let scalars = Array(text.unicodeScalars)
        var i = 0
        while i < scalars.count {
            let s = scalars[i]
            if s.value == 0x0D { // \r
                if !buffer.isEmpty {
                    try postUnicodeSegment(buffer, source: source)
                    buffer.removeAll(keepingCapacity: true)
                }
                try postKeyPress(source: source, keyCode: 0x24)
                if i + 1 < scalars.count && scalars[i + 1].value == 0x0A { // \r\n
                    i += 1
                }
            } else if s.value == 0x0A { // \n
                if !buffer.isEmpty {
                    try postUnicodeSegment(buffer, source: source)
                    buffer.removeAll(keepingCapacity: true)
                }
                try postKeyPress(source: source, keyCode: 0x24)
            } else if s.value == 0x09 { // \t
                if !buffer.isEmpty {
                    try postUnicodeSegment(buffer, source: source)
                    buffer.removeAll(keepingCapacity: true)
                }
                try postKeyPress(source: source, keyCode: 0x30)
            } else {
                buffer.unicodeScalars.append(s)
            }
            i += 1
        }
        if !buffer.isEmpty {
            try postUnicodeSegment(buffer, source: source)
        }

    case "hotkey":
        guard let rawKeys = req.keys, !rawKeys.isEmpty else {
            throw HelperError.usage("hotkey requires non-empty keys")
        }
        var flags: CGEventFlags = []
        var primaryCode: CGKeyCode?
        for rawKey in rawKeys {
            let key = rawKey.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            switch key {
            case "cmd":
                flags.insert(.maskCommand)
            case "ctrl":
                flags.insert(.maskControl)
            case "alt", "opt":
                flags.insert(.maskAlternate)
            case "shift":
                flags.insert(.maskShift)
            case "fn":
                flags.insert(.maskSecondaryFn)
            default:
                guard primaryCode == nil else {
                    throw HelperError.usage("hotkey accepts only one primary key")
                }
                guard let code = virtualKeyMap[key] else {
                    throw HelperError.usage("unsupported hotkey key: \(key)")
                }
                primaryCode = code
            }
        }
        guard let code = primaryCode else {
            throw HelperError.usage("hotkey requires a primary non-modifier key")
        }
        try postKeyPress(source: source, keyCode: code, flags: flags)

    default:
        throw HelperError.usage("unsupported input action: \(req.action)")
    }

    try writeJSON(ControlResponse(action: req.action, ok: true, message: nil))
}

func runCLI() {
    let args = CommandLine.arguments
    guard args.count >= 2 else {
        writeStderr("usage: mac-agent-gui-helper <status|windows|ui-tree|app|input> [--input <path>]")
        Foundation.exit(2)
    }

    let subcommand = args[1]
    let subArgs = Array(args.dropFirst(2))

    do {
        switch subcommand {
        case "status":
            try handleStatus()
        case "windows":
            try handleWindows()
        case "ui-tree":
            try handleUITree(args: subArgs)
        case "app":
            try handleApp(args: subArgs)
        case "input":
            try handleInput(args: subArgs)
        default:
            writeStderr("unknown subcommand: \(subcommand)")
            Foundation.exit(2)
        }
    } catch {
        writeStderr(String(describing: error))
        Foundation.exit(1)
    }
}

runCLI()
