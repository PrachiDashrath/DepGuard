
// One static HTML report from scan results — visual evidence for judges,
// no dashboard server needed. All package text is escaped.
function esc(s){ return String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }
const COLOR={ALLOW:"#1a7f37",WARN:"#b58900",BLOCK:"#cf222e"};
function htmlReport(results, title="DepGuard scan report"){
  const rows=results.map(r=>`<tr>
    <td><strong>${esc(r.name)}</strong>${r.version?`@${esc(r.version)}`:""}<br><small>${esc(r.description||"")}</small></td>
    <td style="color:${COLOR[r.verdict]||"#333"};font-weight:700">${esc(r.verdict)}</td>
    <td>${r.score}/100</td>
    <td>${(r.findings||[]).filter(f=>f.level!=="ok").map(f=>esc(f.message)).join("<br>")||"No issues found"}</td>
  </tr>`).join("\n");
  const counts=v=>results.filter(r=>r.verdict===v).length;
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>${esc(title)}</title>
<style>body{font-family:system-ui,sans-serif;margin:2rem;color:#1f2328}table{border-collapse:collapse;width:100%}th,td{border:1px solid #d0d7de;padding:.5rem;text-align:left;vertical-align:top}th{background:#f6f8fa}small{color:#57606a}</style>
</head><body>
<h1>${esc(title)}</h1>
<p>Generated ${new Date().toISOString()} by DepGuard — pre-install verdicts, before any package code runs.</p>
<p><strong>${counts("ALLOW")} allow · ${counts("WARN")} warn · ${counts("BLOCK")} block</strong> (${results.length} packages)</p>
<table><thead><tr><th>Package</th><th>Verdict</th><th>Risk score</th><th>Findings</th></tr></thead>
<tbody>${rows}</tbody></table>
</body></html>\n`;
}
module.exports={htmlReport,esc};
