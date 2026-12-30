// Reads the text on pictures with macOS's own text recognition. Nothing leaves this Mac.
// usage: osascript -l JavaScript read_screen.js      one picture path per line on stdin, one line of JSON per picture on stdout:
// {"words": [{t, x, y, w, h}]} in pixels, or {"error": "..."}. An unread picture is an error, never an empty screen.
ObjC.import('Vision'); ObjC.import('AppKit')
function read(path) {
    const rep = $.NSBitmapImageRep.imageRepWithContentsOfFile(path)
    if (rep.isNil()) throw new Error('not a picture')
    const W = Number(rep.pixelsWide), H = Number(rep.pixelsHigh)
    const req = $.VNRecognizeTextRequest.alloc.init
    req.recognitionLevel = 0          // accurate
    req.usesLanguageCorrection = false
    req.automaticallyDetectsLanguage = false
    req.recognitionLanguages = $(['en-US'])   // otherwise "TPM" can come back in Cyrillic letters
    const handler = $.VNImageRequestHandler.alloc.initWithURLOptions($.NSURL.fileURLWithPath(path), $.NSDictionary.dictionary)
    const err = Ref()
    if (!handler.performRequestsError($.NSArray.arrayWithObject(req), err)) throw new Error('text recognition failed: ' + ObjC.unwrap(err[0].localizedDescription))
    const out = [], n = Number(req.results.count)
    for (let i = 0; i < n; i++) {
        const o = req.results.objectAtIndex(i), b = o.boundingBox
        out.push({ t: ObjC.unwrap(o.topCandidates(1).objectAtIndex(0).string), x: Math.round(b.origin.x * W), y: Math.round((1 - b.origin.y - b.size.height) * H),
                   w: Math.round(b.size.width * W), h: Math.round(b.size.height * H) })
    }
    return out
}
function run() {
    const stdin = $.NSFileHandle.fileHandleWithStandardInput, stdout = $.NSFileHandle.fileHandleWithStandardOutput
    let buf = ''
    for (;;) {
        const data = stdin.availableData
        if (Number(data.length) === 0) return
        buf += ObjC.unwrap($.NSString.alloc.initWithDataEncoding(data, $.NSUTF8StringEncoding))
        for (let i; (i = buf.indexOf('\n')) >= 0; buf = buf.slice(i + 1)) {
            let r
            try { r = { words: read(buf.slice(0, i)) } } catch (e) { r = { error: String(e.message || e) } }
            stdout.writeData($(JSON.stringify(r) + '\n').dataUsingEncoding($.NSUTF8StringEncoding))
        }
    }
}
