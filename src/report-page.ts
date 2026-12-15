import { renderCreemCheckoutButtonsHtml, isCreemCheckoutEnabled } from "./card-checkout.js";

export const REPORT_TIERS = {
  snapshot: { id: "snapshot", label: "Snapshot", priceUsd: 29, amountMicroUsd: 29_000_000 },
  signed: { id: "signed", label: "Signed Report", priceUsd: 79, amountMicroUsd: 79_000_000 },
} as const;
export type ReportTierId = keyof typeof REPORT_TIERS;

export function reportSignMessage(tier: ReportTierId, address: string, txHash: string): string {
  return `BaseGuard Report ${tier} ${address.toLowerCase()}: ${txHash.toLowerCase()}`;
}

const USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

export function renderReportHtml(config: { payTo: string; publicBaseUrl: string }): string {
  const cardButtons = renderCreemCheckoutButtonsHtml(["signed_report_79"]);
  const cardNote = isCreemCheckoutEnabled()
    ? "Pay by card below, or pay in USDC on Base with your wallet."
    : "Card checkout is not open yet; pay in USDC on Base with your wallet.";
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Token Risk Report — BaseGuard</title>
<meta name="description" content="Free token risk preview, $29 Snapshot and $79 Ed25519-signed token-risk report. Pay in USDC on Base. No custody, no trade execution.">
<style>body{font-family:system-ui,sans-serif;background:#0b0f0e;color:#e8f0ec;margin:0;padding:24px}main{max-width:820px;margin:0 auto}.card{background:#121816;border:1px solid #24302b;border-radius:14px;padding:20px;margin:16px 0}input{width:100%;padding:12px;border-radius:8px;border:1px solid #33423b;background:#0b0f0e;color:#e8f0ec;box-sizing:border-box}button{background:#c9a227;color:#111;border:0;padding:12px 18px;border-radius:8px;font-weight:700;cursor:pointer;margin:8px 8px 0 0}button.secondary{background:#24302b;color:#e8f0ec}pre{white-space:pre-wrap;word-break:break-word;background:#0b0f0e;padding:14px;border-radius:8px;overflow:auto}a{color:#c9a227}.muted{color:#9db3a8;font-size:.9rem}</style></head>
<body><main>
<h1>Token Risk Report</h1>
<p>Check any Base token contract before you trust it. Start with the free preview, then get the full report.</p>
<section class="card"><h2>Free preview</h2>
<input id="addr" placeholder="Token contract address 0x..." autocomplete="off">
<button id="previewBtn">Run free preview</button>
<pre id="previewOut" hidden></pre></section>
<section class="card"><h2>Snapshot — $29</h2>
<p>Full token-risk audit: risk score, verdict, security signals, token metadata and findings, delivered instantly as JSON.</p>
<button data-tier="snapshot">Pay $29 in USDC</button></section>
<section class="card"><h2>Signed Report — $79</h2>
<p>Deep honeypot audit plus Ed25519-signed, timestamped attestation you can share and verify. Delivered instantly as JSON.</p>
<button data-tier="signed">Pay $79 in USDC</button>
${cardButtons}</section>
<p class="muted">${cardNote} Payment goes to <code>${config.payTo}</code> on Base. After paying, your wallet signs a short message binding the payment to your report; the report is delivered in this page. Informational security data only — no custody, no trade execution, no profit guarantee, no personalized investment advice.</p>
<pre id="out" hidden></pre>
<footer class="muted"><a href="/terms">Terms</a> · <a href="/refund">Refund Policy</a> · <a href="/privacy">Privacy</a> · <a href="/methodology">Methodology</a> · Support: <a href="mailto:support@baseguard.xyz">support@baseguard.xyz</a></footer>
</main>
<script>
const PAY_TO=${JSON.stringify(config.payTo)},USDC=${JSON.stringify(USDC_BASE)};
const $=id=>document.getElementById(id);
function show(el,obj){el.hidden=false;el.textContent=typeof obj==="string"?obj:JSON.stringify(obj,null,2)}
$("previewBtn").onclick=async()=>{const a=$("addr").value.trim();show($("previewOut"),"Running preview...");
 try{const r=await fetch("/api/v1/report/preview",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({address:a})});
 show($("previewOut"),await r.json())}catch(e){show($("previewOut"),String(e))}};
function transferData(to,amountMicro){const sel="a9059cbb";const t=to.toLowerCase().replace("0x","").padStart(64,"0");const v=BigInt(amountMicro).toString(16).padStart(64,"0");return "0x"+sel+t+v}
async function pay(tier,price){
 const a=$("addr").value.trim();
 if(!/^0x[a-fA-F0-9]{40}$/.test(a)){show($("out"),"Enter the token contract address first (free preview box).");return}
 if(!window.ethereum){show($("out"),"No wallet found. Install MetaMask or another EVM wallet, or email support@baseguard.xyz.");return}
 try{
  const accounts=await window.ethereum.request({method:"eth_requestAccounts"});
  const from=accounts[0];
  try{await window.ethereum.request({method:"wallet_switchEthereumChain",params:[{chainId:"0x2105"}]})}catch(e){}
  show($("out"),"Confirm the USDC payment in your wallet...");
  const txHash=await window.ethereum.request({method:"eth_sendTransaction",params:[{from,to:USDC,data:transferData(PAY_TO,price*1000000)}]});
  show($("out"),"Payment sent: "+txHash+"\\nWaiting for confirmation...");
  for(let i=0;i<60;i++){const rc=await window.ethereum.request({method:"eth_getTransactionReceipt",params:[txHash]});if(rc)break;await new Promise(r=>setTimeout(r,3000))}
  const message="BaseGuard Report "+tier+" "+a.toLowerCase()+": "+txHash.toLowerCase();
  const signature=await window.ethereum.request({method:"personal_sign",params:[message,from]});
  show($("out"),"Payment confirmed. Generating your report...");
  const r=await fetch("/api/v1/report/purchase",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({tier,address:a,txHash,signature})});
  const data=await r.json();show($("out"),data);
  if(r.ok){const blob=new Blob([JSON.stringify(data,null,2)],{type:"application/json"});const l=document.createElement("a");l.href=URL.createObjectURL(blob);l.download="baseguard-report-"+tier+".json";l.textContent="Download report JSON";$("out").after(l)}
 }catch(e){show($("out"),"Payment not completed: "+(e&&e.message?e.message:String(e))+"\\nIf USDC was sent, email support@baseguard.xyz with the tx hash.")}
}
document.querySelectorAll("[data-tier]").forEach(b=>b.onclick=()=>pay(b.dataset.tier,b.dataset.tier==="signed"?79:29));
</script></body></html>`;
}
