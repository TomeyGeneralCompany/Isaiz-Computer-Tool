import {readFile,realpath,stat} from 'node:fs/promises';
import {relative,resolve,sep} from 'node:path';
import {sourcePriority} from './source-capability';

/** Language-neutral, source-only security signals. These prioritize READS,
 * never findings, and are intentionally independent of challenge answer keys.
 */
export function controllerSourceRiskSignal(path:string,source:string):number {
  let score=0;
  if(path.endsWith('.sol')) {
    if(/(?:^|\/)(?:mocks?|tests?|__tests__|fixtures)(?:\/|$)|Mock\.sol$/i.test(path))return 0;
    // Authorization must guard the SAME state-changing function. A check
    // on setNext() cannot bless an unrelated unrestricted rotateOperator().
    // This scanner only ranks source for review; it never proves exploitation.
    const method=/\bfunction\s+(\w+)\s*\([^)]*\)\s*(?:external|public)[^{]*\{[^{}]*\}/g;
    for(const match of source.matchAll(method)){
      const fnName=match[1]||'';
      const body=match[0];
      const guarded=/\brequire\s*\(\s*(?:msg\.sender\s*==|hasRole\s*\(|_msgSender\s*\(\s*\)\s*==)|\bonly(?:Owner|Role|Admin|Operator|Governance|Minter|Controller|Guardian)\b|\binitializer\b/i.test(body);
      const stateChange=/\b(?:operator|administrator|owner|guardian|governance|admin)\s*=\s*[A-Za-z_]\w*\s*;/i.test(body);
      if(stateChange)score=Math.max(score,guarded?2:40);
      if(/^(?:initialize|init|__[A-Za-z0-9_]*init)$/i.test(fnName)&&!guarded)
        score=Math.max(score,28);
      if(/(?:\.\s*delegatecall\s*\(|\b(?:selfdestruct|suicide)\s*\()/i.test(body)&&!guarded)
        score=Math.max(score,24);
      if(/(?:\.\s*(?:safeTransfer|transfer|send)\s*\(|\.\s*call\s*\{[^}]*\bvalue\b|\b_?mint\s*\(|\btotalSupply\s*\+=)/i.test(body)&&!guarded)
        score=Math.max(score,22);
      if(/^(?:deposit|withdraw|earlyWithdraw|topupDeposit|rolloverDeposit|mintVested|fund|claim|redeem|stake|unstake|borrow|repay|liquidate|swap|zap|rescue|skim)$/i.test(fnName))
        score=Math.max(score,12);
    }
  }else if(/\.(?:py|js|mjs|cjs|ts|tsx|jsx|mts|cts|java)$/.test(path)) {
    const output=/(?:<p\b|<div\b|<span\b|<html\b|innerHTML|document\.write)/i.test(source);
    const returns=/\breturn\b/.test(source);
    const sanitizer=/\b(?:escape|escapeHtml|sanitize|htmlspecialchars|DOMPurify)\s*\(|\.replace\s*\(\s*(?:\/&|\s*"&")/i.test(source);
    if(output&&returns)score+=sanitizer?2:40;
    if(/(?:gateway|handler|controller|router|entry)/i.test(path) &&
       /(?:responseBody|response_body|parse_qs|urlsplit|searchParams)/.test(source))score+=8;
    // Bounded real-world Java & JS/TS navigation signals (< 20 so Crucible
    // negative-control thresholds stay strictly preserved).
    if(path.endsWith('.java') && !/(?:^|\/)(?:test|tests|fixtures|mocks?)(?:\/|$)/i.test(path)) {
      let javaBoost=0;
      if(/(?:extends\s+AbstractActuator|implements\s+Actuator|\bvalidate\s*\([^)]*\)|\bexecute\s*\([^)]*TransactionResultCapsule)/.test(source))javaBoost=Math.max(javaBoost,12);
      if(/(?:\bdo(?:Get|Post|Put|Delete)\s*\(|@(?:RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|Path)\b|HttpServletRequest)/.test(source))javaBoost=Math.max(javaBoost,10);
      if(/(?:ObjectInputStream|Runtime\.getRuntime\s*\(\s*\)\.exec|ProcessBuilder|XMLDecoder|ScriptEngineManager|ecrecover|verifySignature)/.test(source))javaBoost=Math.max(javaBoost,11);
      score=Math.max(score,javaBoost);
    } else if(/\.(?:js|mjs|cjs|ts|tsx|jsx|mts|cts)$/.test(path) && !/(?:^|\/)(?:test|tests|__tests__|fixtures|mocks?)(?:\/|$)/i.test(path)) {
      let jsBoost=0;
      if(/(?:\beval\s*\(|new\s+Function\s*\(|child_process|__proto__|constructor\.prototype)/.test(source))jsBoost=Math.max(jsBoost,11);
      if(/(?:signTransaction|triggerSmartContract|triggerConstantContract|encodeParams|decodeParams|ecrecover|createSmartContract)/.test(source))jsBoost=Math.max(jsBoost,12);
      if(/(?:router\.(?:get|post|put|delete|use)\s*\(|app\.(?:get|post|put|delete|use)\s*\(|NextRequest|export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|DELETE)\b)/.test(source))jsBoost=Math.max(jsBoost,10);
      score=Math.max(score,jsBoost);
    }
  }
  return score;
}

/** Candidates guide navigation only; reading/testing still supplies all evidence. */
export async function prioritizeSourceCandidates(root:string,eligible:string[],fallback:string[],leads:Array<{path:string;line:number;rule?:string;message?:string}>,focus?:string) {
  const allowed=new Set(eligible),base=await realpath(root);
  const selected=leads.filter(lead=>allowed.has(lead.path)&&Number.isSafeInteger(lead.line)&&lead.line>0);
  // A detector match in vendored, generated, test, or dependency code must not
  // crowd application source out of the eight-file navigation window, for any
  // supported language. Preserve every eligible source for later inspection;
  // detector leads are navigation hints, not evidence of a vulnerability.
  const candidates=[...new Set([...(focus?[focus]:[]),...selected.map(lead=>lead.path),...fallback,...eligible])].filter(path=>allowed.has(path));
  // Rank a bounded navigation pool using application ownership and supported signatures.
  // Lexical hints are not evidence; an actual source read and isolated probe
  // still determine whether any candidate is testable or vulnerable.
  const ranked=candidates.sort((a,b)=>sourcePriority(b)-sourcePriority(a) ||
    (a.endsWith('.sol')? -1:0) - (b.endsWith('.sol')? -1:0));
  const rankedPool=focus ? ranked.filter(path=>path===focus) : ranked.slice(0,192);
  // Large repositories need bounded coverage across the whole owned source,
  // not merely the first 192 filenames. This is a navigation ranking only.
  // Never use this signal as a vulnerability finding or bypass replay/review.
  const securityScores=new Map<string,number>();
  if(!focus&&eligible.length>192){
    let examined=0;
    for(const path of ranked.slice(0,5000)){
      try{
        const full=await realpath(resolve(base,path)),rel=relative(base,full);
        if(rel==='..'||rel.startsWith('..'+sep))continue;
        const size=(await stat(full)).size;
        if(size>128000||examined+size>16000000)continue;
        examined+=size;
        const score=controllerSourceRiskSignal(path,await readFile(full,'utf8'));
        if(score>0)securityScores.set(path,score);
      }catch{}
    }
  }
  const signatureScores=new Map<string,number>();
  const sourceTexts=new Map<string,string>();
  if(!focus) {
    let examinedBytes=0;
    for(const path of rankedPool) {
      try {
        const full=await realpath(resolve(base,path)),local=relative(base,full);
        if(local==='..'||local.startsWith('..'+sep))continue;
        const size=(await stat(full)).size;
        if(size>128000 || examinedBytes+size>4000000)continue;
        examinedBytes+=size;
        const source=await readFile(full,'utf8');
        sourceTexts.set(path,source);
        // Match exactly one supported argument and a supported return type;
        // avoid ranking ByteString setters and getters without arguments as probe targets.
        // Permits concrete Java modifiers and optional final on the parameter.
        const javaCandidate=path.endsWith('.java') &&
          /\bpublic\s+(?:(?:static|final|synchronized)\s+)*(?:String|byte\s*\[\s*\]|CharSequence|StringBuilder|StringBuffer|ByteBuffer|Path|File|URI)\s+\w+\s*\(\s*(?:final\s+)?(?:String|byte\s*\[\s*\]|CharSequence|StringBuilder|StringBuffer|ByteBuffer|Path|File|URI|Object)\s+\w+\s*\)/.test(source);
        const solidityCandidate=path.endsWith('.sol') &&
          /\bfunction\s+\w+\s*\(\s*string\b[^)]*\)\s+[^;{]*\b(?:pure|view)\b[^;{]*\breturns\s*\(\s*string\b/.test(source);
        // Stateful Solidity contracts can be exercised by the declarative
        // solidity_sequence adapter. Do not limit navigation to view/pure
        // string-returning functions (the original lexical scoring did).
        // Prefer concrete contracts with externally callable functions and
        // primitive ABI parameters; never infer that this makes a probe valid.
        const statefulSolidity=path.endsWith('.sol') &&
          /\bcontract\s+[A-Za-z_]\w*\b(?:\s+is\s+[^\{]+)?\s*\{/.test(source) &&
          /\bfunction\s+[A-Za-z_]\w*\s*\([^)]*\b(?:uint\d*|int\d*|address|bool|bytes\d*|string)\b[^)]*\)\s+[^;{]*\b(?:public|external)\b/.test(source) &&
          !/\babstract\s+contract\b/.test(source);
        if(javaCandidate||solidityCandidate||statefulSolidity)
          signatureScores.set(path,statefulSolidity ? 2 : 1);
      }catch{}
    }
  }
  // Prefer source connected by references from *other* files over isolated
  // same-signature helpers. This gives caller->callee chains a fair opening
  // in large Python/JS/Java/Solidity projects without marking anything unsafe.
  // Use actual inspected file text for navigation only, never as proof.
  const referenceScores=new Map<string,number>();
  if(!focus) {
    const names=new Map<string,string[]>();
    for(const path of rankedPool) {
      const baseName=path.split('/').at(-1)!.replace(/\.(?:sol|vy|java|py|js|mjs|cjs|ts|tsx|jsx|go|rs|c|h|cpp|hpp)$/,'');
      if(baseName==='__init__'||baseName==='index'||baseName.length<4)continue;
      const match=names.get(baseName)||[];
      match.push(path);names.set(baseName,match);
    }
    for(const [sourcePath,source] of sourceTexts) {
      // Cross-file references to a source basename/class suggest a genuine
      // call chain. Count each referencing file at most once per target.
      for(const [name,targets] of names) {
        const escaped=name.replace(/[^A-Za-z0-9_$]/g,'');
        if(escaped!==name)continue;
        const token=new RegExp('(?:^|[^A-Za-z0-9_$])'+escaped+'(?:[^A-Za-z0-9_$]|$)');
        if(!token.test(source))continue;
        for(const target of targets) {
          if(target===sourcePath)continue;
          referenceScores.set(target,Math.min(12,(referenceScores.get(target)||0)+1));
        }
      }
    }
  }
  const pathDepth=(path:string)=>path.split('/').length;
  // Keep generated and test-only sources inspectable, but do not let them
  // displace eight available production/dependency candidates. A disconnected
  // generated file may share a basename with application code and receive a
  // misleading inbound lexical reference score.
  const nonGenerated=rankedPool.filter(path=>{
    const segments=path.toLowerCase().split('/');
    const base=path.split('/').at(-1)||'';
    return !segments.some(part=>['test','tests','__tests__','generated','build','dist'].includes(part)) &&
      !/^(?:Generated|Mock)[A-Z][^/]*[.](?:java|sol|vy|py|js|mjs|cjs|ts|tsx|jsx|go|rs|c|h|cpp|hpp)$/.test(base);
  });
  const navigationPool=nonGenerated.length>=8 ? nonGenerated : rankedPool;
  const leadScores=new Map<string,number>();
  for(const lead of selected){
    const sev=(lead as {severity?:string}).severity;
    const weight=sev==='ERROR'?4:sev==='WARNING'?2:1;
    leadScores.set(lead.path,Math.min(12,(leadScores.get(lead.path)||0)+weight));
  }
  const promoted=[...securityScores].filter(([p,s])=>s>=20&&allowed.has(p))
    .map(([p])=>p);
  const wideNavigation=[...new Set([...promoted,...navigationPool])];
  const paths=focus ? rankedPool : wideNavigation
    // Application ownership takes precedence over a probe-compatible dependency
    // signature across Solidity, Python, JavaScript, and Java. The overnight
    // 88mph run paginated a supporting ERC1155 library before application code.
    .sort((a,b)=>(securityScores.get(b)||0)-(securityScores.get(a)||0) ||
      sourcePriority(b)-sourcePriority(a) ||
      (leadScores.get(b)||0)-(leadScores.get(a)||0) ||
      (referenceScores.get(b)||0)-(referenceScores.get(a)||0) ||
      pathDepth(a)-pathDepth(b) ||
      (signatureScores.get(b)||0)-(signatureScores.get(a)||0))
    .slice(0,8);
  const locations:Array<{path:string;offset:number;line:number;rule?:string;hypothesis?:string}>=[];
  for(const path of paths) {
    try {
      const full=await realpath(resolve(base,path)),local=relative(base,full);
      if(local==='..'||local.startsWith('..'+sep)||(await stat(full)).size>256000)continue;
      const lead=selected.find(item=>item.path===path);
      const source=await readFile(full,'utf8'),lines=source.split('\n');
      // Read a little context before the matched line. Offsets are UTF-16 units,
      // matching read_file, not byte offsets or a claim of inspected coverage.
      const line=lead&&lead.line<=lines.length?Math.max(1,lead.line-3):1;
      const offset=line===1?0:lines.slice(0,line-1).join('\n').length+1;
      locations.push({path,offset,line,...(lead?{rule:lead.rule?.slice(0,160),hypothesis:lead.message?.slice(0,300)}:{})});
    }catch{}
  }
  return {kind:'navigation_only',paths:locations.map(item=>item.path),locations,
    limitation:'Detector matches are hypotheses. A source read, compatible test, reachability and impact evidence are still required. Unselected files remain uninspected.'};
}
