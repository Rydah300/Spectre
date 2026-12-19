// packer.js — 1.1MB morphing matrix-table VM packer (Section 8xx+ / unitPhaseNNN / "x:y")
// Per-build randomness: header vocab/start/count, phase start, chunk count, chunk order,
// LCG constants, modBase, resolver identifier names, decoy volume.
// Emits strict ES5 valid in Node, V8, and Windows Script Host (cscript/wscript).

const crypto = require("crypto");

function makeRng(seedHex) {
    let state = crypto.createHash("sha256").update(String(seedHex)).digest();
    let off = 0;
    return function nextByte() {
        if (off >= state.length) {
            state = crypto.createHash("sha256").update(state).digest();
            off = 0;
        }
        return state[off++];
    };
}

const ADJ_A = [
    "Deterministic", "Responsive", "Virtualized", "Fallback", "Canonical",
    "Secondary", "Incremental", "Localized", "Declarative", "Buffered",
    "Synchronized", "Contextual", "Composite", "Adaptive", "Hierarchical",
    "Primary", "Provisional", "Modular", "Dynamic", "Normalized",
    "Asynchronous", "Distributed", "Indexed", "Scoped", "Latent",
    "Bounded", "Lazy", "Eager", "Reactive", "Isolated", "Coherent",
    "Unified", "Federated", "Cascaded", "Nested", "Parallel"
];
const ADJ_B = [
    "Resolver", "Observer", "Component", "Typography", "Coordinator",
    "Provider", "Stream", "Adapter", "Presentation", "Layout",
    "Template", "Buffer", "Navigation", "Scheduler", "Container",
    "Viewport", "Formatter", "DataGrid", "Tokenizer", "Registry",
    "Telemetry", "Channel", "Canvas", "Surface", "Matrix", "Panel",
    "Pipeline", "Node", "Segment", "Cursor", "Toolbar", "Sidebar",
    "Dispatcher", "Ledger", "Index", "Router", "Broker", "Kernel"
];
const NOUN_C = [
    "Transition", "Control", "Interface", "Aggregation", "Projection",
    "Calibration", "Serialization", "Mapping", "Alignment", "Synchronization",
    "Interpolation", "Allocation", "Specification", "Validation", "Reference",
    "Dispatch", "Envelope", "Scaling", "Hash", "Parity", "Boundary",
    "Bridge", "Cache", "Frame", "Window", "Sweep", "Pass", "Cascade"
];

function pick(rng, arr) { return arr[rng() % arr.length]; }

function randIdent(rng, len) {
    const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let s = "";
    for (let i = 0; i < (len || 4); i++) s += chars[rng() % chars.length];
    return "_" + s;
}

function encodeSectionPairs(text, phaseSeed, lcgA, lcgC, modBase) {
    const pairs = [];
    let k = phaseSeed & 0xFFFF;
    const A = lcgA || 25173, C = lcgC || 13849, M = modBase || 60000;
    for (let i = 0; i < text.length; i++) {
        const c = text.charCodeAt(i);
        k = (k * A + C) & 0xFFFF;
        const x = ((c ^ k) % M) + 100;
        const y = (((c + k + 12345) & 0xFFFF) % M) + 100;
        pairs.push(x + ":" + y);
    }
    return pairs;
}

function buildDecoySection(pairCount, phaseSeed, lcgA, lcgC, modBase) {
    const pairs = [];
    let k = phaseSeed & 0xFFFF;
    const A = lcgA || 25173, C = lcgC || 13849, M = modBase || 60000;
    for (let i = 0; i < pairCount; i++) {
        k = (k * A + C) & 0xFFFF;
        const c = 0x20;
        const x = ((c ^ k) % M) + 100;
        const y = (((c + k + 12345) & 0xFFFF) % M) + 100;
        pairs.push(x + ":" + y);
    }
    return pairs;
}

function formatPairsArray(pairs, indent) {
    const lines = [];
    const ind = indent || "  ";
    for (let i = 0; i < pairs.length; i += 4) {
        lines.push(ind + pairs.slice(i, i + 4).map(p => `"${p}"`).join(", "));
    }
    return "[\n" + lines.join(",\n") + "\n]";
}

function packDropper(source, salt, opts) {
    const options = opts || {};
    const rng = makeRng(salt);
    const targetBytes = options.targetBytes || Math.floor((1.05 + (rng() % 25) / 100) * 1024 * 1024);

    const realChunkCount = 4 + (rng() % 6);
    const baseSecNum = 500 + (rng() % 500);
    const headerSectionTarget = 700 + (rng() % 400);
    const basePhase = 100 + (rng() % 300);
    const lcgA = [25173, 29161, 17647, 31133][rng() % 4];
    const lcgC = [13849, 49371, 28411, 19283][rng() % 4];
    const phasePrefix = "unitPhase" + (rng() % 3 === 0 ? "V" : "");
    const modBase = [60000, 58000, 62000, 55000][rng() % 4];

    const idMeta = randIdent(rng, 3);
    const idDec = randIdent(rng, 3);
    const idCode = randIdent(rng, 3);
    const idLoopI = randIdent(rng, 2);
    const idSeedK = randIdent(rng, 2);
    const idPair = randIdent(rng, 3);
    const idOut = randIdent(rng, 2);

    const rawLines = source.replace(/\r\n/g, "\n").split("\n");
    const perChunk = Math.max(1, Math.ceil(rawLines.length / realChunkCount));
    const realChunks = [];
    for (let i = 0; i < rawLines.length; i += perChunk) {
        realChunks.push(rawLines.slice(i, i + perChunk).join("\n"));
    }

    let secNum = baseSecNum;
    let phaseNum = basePhase;

    const comments = [];
    const decls = [];
    const meta = [];

    for (let i = 0; i < headerSectionTarget; i++) {
        const a = pick(rng, ADJ_A);
        const b = pick(rng, ADJ_B);
        const c = pick(rng, NOUN_C);
        comments.push(` * Section ${secNum++}: ${a} ${b} & ${c}`);
    }

    const order = realChunks.map((_, i) => i);
    for (let i = order.length - 1; i > 0; i--) {
        const j = rng() % (i + 1);
        [order[i], order[j]] = [order[j], order[i]];
    }

    realChunks.forEach((chunk, idx) => {
        const seed = (rng() << 8) | rng();
        const pairs = encodeSectionPairs(chunk, seed, lcgA, lcgC, modBase);
        const phaseVar = phasePrefix + (phaseNum++);
        decls.push(`var ${phaseVar} = ${formatPairsArray(pairs)};`);
        meta.push({ phaseVar, seed, real: true, order: order[idx] });
    });

    let currentSize = comments.join("\n").length + decls.join("\n").length + 4096;
    let decoyIdx = 0;
    while (currentSize < targetBytes && decoyIdx < 400) {
        const remaining = targetBytes - currentSize;
        const pairsNeeded = Math.max(64, Math.min(4000, Math.floor(remaining / 22)));
        const seed = (rng() << 8) | rng();
        const pairs = buildDecoySection(pairsNeeded, seed, lcgA, lcgC, modBase);
        const phaseVar = phasePrefix + (phaseNum++);
        const arrStr = formatPairsArray(pairs);
        decls.push(`var ${phaseVar} = ${arrStr};`);
        meta.push({ phaseVar, seed, real: false, order: 999 });
        currentSize += (phaseVar + arrStr).length + 16;
        decoyIdx++;
    }

    const realMeta = meta.filter(m => m.real).sort((a, b) => a.order - b.order);
    const realMetaJs = realMeta.map(m => `["${m.phaseVar}",${m.seed}]`).join(",");

    const runtime = `
(function(){
  var ${idMeta}=[${realMetaJs}];
  function ${idDec}(a,s){
    var ${idOut}="",${idSeedK}=s&65535;
    for(var ${idLoopI}=0;${idLoopI}<a.length;${idLoopI}++){
      var ${idPair}=a[${idLoopI}].split(":"),x=(parseInt(${idPair}[0],10)-100)&65535;
      ${idSeedK}=(${idSeedK}*${lcgA}+${lcgC})&65535;
      ${idOut}+=String.fromCharCode((x^${idSeedK})&65535);
    }
    return ${idOut};
  }
  var ${idCode}="";
  for(var ${idLoopI}=0;${idLoopI}<${idMeta}.length;${idLoopI}++){
    var nm=${idMeta}[${idLoopI}][0],sd=${idMeta}[${idLoopI}][1];
    var arr=(typeof this!=="undefined"&&this[nm])?this[nm]:eval(nm);
    ${idCode}+=${idDec}(arr,sd)+"\\n";
  }
  if(typeof Function!=="undefined"){(new Function(${idCode}))();}
  else{eval(${idCode});}
})();`.trim();

    const header = `/*\n${comments.join("\n")}\n */\n`;
    return header + decls.join("\n") + "\n" + runtime + "\n";
}

module.exports = { packDropper };
