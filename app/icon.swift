// Draws the app icon: swift icon.swift <output.png> <pixels>
import AppKit
let size = CGFloat(Int(CommandLine.arguments[2])!)
let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(size), pixelsHigh: Int(size), bitsPerSample: 8,
                           samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
NSGraphicsContext.saveGraphicsState()
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
let r = NSRect(x: size * 0.1, y: size * 0.1, width: size * 0.8, height: size * 0.8)
NSGradient(starting: NSColor(srgbRed: 0.16, green: 0.38, blue: 0.68, alpha: 1), ending: NSColor(srgbRed: 0.05, green: 0.17, blue: 0.38, alpha: 1))!
    .draw(in: NSBezierPath(roundedRect: r, xRadius: size * 0.18, yRadius: size * 0.18), angle: -90)
let conf = NSImage.SymbolConfiguration(pointSize: size * 0.42, weight: .medium).applying(.init(paletteColors: [.white]))
let symbol = NSImage(systemSymbolName: "lock.shield", accessibilityDescription: nil)!.withSymbolConfiguration(conf)!
symbol.draw(in: NSRect(x: (size - symbol.size.width) / 2, y: (size - symbol.size.height) / 2, width: symbol.size.width, height: symbol.size.height))
NSGraphicsContext.restoreGraphicsState()
try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: CommandLine.arguments[1]))
