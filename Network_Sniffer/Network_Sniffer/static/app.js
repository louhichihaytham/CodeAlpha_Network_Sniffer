const COLORS={TCP:'--tcp',UDP:'--udp',DNS:'--dns',HTTP:'--http',TLS:'--tls',ICMP:'--icmp',ICMPv6:'--icmp',ARP:'--arp',Other:'--other'};
const css=n=>getComputedStyle(document.documentElement).getPropertyValue(n).trim();
const col=p=>css(COLORS[p]||'--other');
const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

const fmtBytes=n=>{const u=['B','KB','MB','GB','TB'];let i=0;while(n>=1024&&i<4){n/=1024;i++}return (i?n.toFixed(1):n)+' '+u[i]};
const fmtBits=n=>{const u=['bps','Kbps','Mbps','Gbps'];let i=0;while(n>=1000&&i<3){n/=1000;i++}return (i?n.toFixed(1):n)+' '+u[i]};
const fmtUp=s=>s<60?s+'s':s<3600?Math.floor(s/60)+'m '+s%60+'s':Math.floor(s/3600)+'h '+Math.floor(s%3600/60)+'m';
const fmtTime=t=>{const d=new Date(t*1000);return d.toLocaleTimeString([], {hour12:false})+'.'+String(d.getMilliseconds()).padStart(3,'0')};

/* ---------- charts ---------- */
function setup(c){const r=devicePixelRatio||1,w=c.clientWidth,h=c.clientHeight;
  c.width=w*r;c.height=h*r;const x=c.getContext('2d');x.setTransform(r,0,0,r,0,0);x.clearRect(0,0,w,h);return [x,w,h]}

function drawLine(tl){
  const [x,w,h]=setup($('chart'));const L=44,R=54,T=8,B=20;
  const series=[{k:1,color:css('--accent')},{k:2,color:css('--warn'),mul:8}];
  x.font='11px system-ui';x.lineWidth=1;
  const grid=css('--line'),mute=css('--mute');
  const maxes=series.map(s=>Math.max(1,...tl.map(r=>r[s.k]*(s.mul||1))));
  for(let i=0;i<=4;i++){const y=T+(h-T-B)*i/4;x.strokeStyle=grid;x.beginPath();x.moveTo(L,y);x.lineTo(w-R,y);x.stroke();
    x.fillStyle=mute;x.textAlign='right';x.fillText(Math.round(maxes[0]*(1-i/4)),L-6,y+4);
    x.textAlign='left';x.fillText(fmtBits(maxes[1]*(1-i/4)),w-R+6,y+4)}
  series.forEach((s,si)=>{
    x.strokeStyle=s.color;x.lineWidth=2;x.beginPath();
    tl.forEach((r,i)=>{const px=L+(w-L-R)*i/(tl.length-1),py=T+(h-T-B)*(1-r[s.k]*(s.mul||1)/maxes[si]);
      i?x.lineTo(px,py):x.moveTo(px,py)});x.stroke();
    if(si===0){x.lineTo(w-R,h-B);x.lineTo(L,h-B);x.closePath();x.globalAlpha=.12;x.fillStyle=s.color;x.fill();x.globalAlpha=1}
  });
  x.fillStyle=mute;x.textAlign='left';x.fillText('-90s',L,h-5);x.textAlign='right';x.fillText('now',w-R,h-5);
}

function drawDonut(p){
  const [x,w,h]=setup($('donut'));const entries=Object.entries(p).sort((a,b)=>b[1]-a[1]);
  const total=entries.reduce((s,e)=>s+e[1],0);
  const cx=w/2,cy=h/2,r=Math.min(w,h)/2-4;
  if(!total){x.strokeStyle=css('--line');x.lineWidth=18;x.beginPath();x.arc(cx,cy,r-9,0,7);x.stroke();return}
  let a=-Math.PI/2;
  entries.forEach(([k,v])=>{const d=2*Math.PI*v/total;x.strokeStyle=col(k);x.lineWidth=18;
    x.beginPath();x.arc(cx,cy,r-9,a,a+d);x.stroke();a+=d});
  x.fillStyle=css('--text');x.font='600 20px system-ui';x.textAlign='center';x.fillText(entries.length,cx,cy+4);
  x.font='11px system-ui';x.fillStyle=css('--mute');x.fillText('protocols',cx,cy+20);
  $('protoLegend').innerHTML=entries.map(([k,v])=>
    `<span><i class="dot" style="background:${col(k)}"></i>${esc(k)} ${(100*v/total).toFixed(1)}%</span>`).join('');
}

/* ---------- lists ---------- */
function bars(el,items,label,val,fmt){
  if(!items.length){$(el).innerHTML='<div class="empty">Waiting for traffic…</div>';return}
  const max=Math.max(...items.map(val));
  $(el).innerHTML=items.map(i=>`<div class="row"><span class="n mono" title="${esc(label(i))}">${esc(label(i))}</span>
    <span class="v">${fmt(val(i))}</span></div><div class="bar" style="width:${Math.max(2,100*val(i)/max)}%"></div>`).join('');
}

let lastAlerts=0;
function renderStats(s){
  $('k_pkts').textContent=s.total_pkts.toLocaleString();
  $('k_bytes').textContent=fmtBytes(s.total_bytes);
  $('k_pps').textContent=s.pps.toLocaleString();
  $('k_bps').textContent=fmtBits(s.bps);
  $('k_hosts').textContent=s.hosts.toLocaleString();
  $('k_alerts').textContent=s.alerts.length;
  $('uptime').textContent='Up '+fmtUp(s.uptime);
  $('state').textContent=s.paused?'Paused':'Capturing';
  $('live').className='live'+(s.paused?' off':'');
  $('pauseBtn').textContent=s.paused?'Resume capture':'Pause capture';
  drawLine(s.timeline);drawDonut(s.protocols);
  bars('top_src',s.top_src,i=>i[0],i=>i[1],fmtBytes);
  bars('top_dst',s.top_dst,i=>i[0],i=>i[1],fmtBytes);
  $('ports').innerHTML=s.ports.length?s.ports.map(p=>`<div class="row"><span class="n mono">${esc(p[0])}/${p[1]}${p[2]?' · '+esc(p[2]):''}</span><span class="v">${p[3].toLocaleString()} pkts</span></div>`).join(''):'<div class="empty">Waiting for traffic…</div>';
  $('convs').innerHTML=s.convs.length?s.convs.map(c=>`<div class="row"><span class="n mono">${esc(c[0])} → ${esc(c[1])}</span><span class="v">${c[2].toLocaleString()} pkts · ${fmtBytes(c[3])}</span></div>`).join(''):'<div class="empty">Waiting for traffic…</div>';
  $('domains').innerHTML=s.domains.length?s.domains.map(d=>`<div class="row"><span class="n mono">${esc(d[0])}</span><span class="v">${d[1]}×</span></div>`).join(''):'<div class="empty">No names seen yet. Browse the web or run a DNS lookup.</div>';
  $('alerts').innerHTML=s.alerts.length?s.alerts.map(a=>`<div class="alert ${a.level}"><b>${esc(a.title)} <span class="mono">· ${fmtTime(a.ts)}</span></b><span>${esc(a.detail)}</span></div>`).join(''):'<div class="empty">No suspicious activity detected. Checks: port scans, SYN floods, ARP spoofing, DNS tunnelling.</div>';
}

/* ---------- packet table ---------- */
let packets=[],lastId=0,follow=true,selected=null;
const MAX_ROWS=300,known=new Set();
function match(p){
  const q=$('q').value.trim().toLowerCase(),pf=$('pf').value;
  if(pf&&p.proto!==pf)return false;
  if(!q)return true;
  return (p.src+' '+p.dst+' '+p.proto+' '+(p.sport??'')+' '+(p.dport??'')+' '+p.info).toLowerCase().includes(q);
}
function render(){
  const rows=packets.filter(match).slice(-MAX_ROWS);
  $('rows').innerHTML=rows.map(p=>`<tr data-id="${p.id}" class="${p.id===selected?'sel':''}">
    <td class="mono">${p.id}</td><td class="mono">${fmtTime(p.ts)}</td>
    <td><span class="tag" style="background:${col(p.proto)}">${esc(p.proto)}</span></td>
    <td class="mono">${esc(p.src)}${p.sport!=null?':'+p.sport:''}</td>
    <td class="mono">${esc(p.dst)}${p.dport!=null?':'+p.dport:''}</td>
    <td class="mono">${p.size}</td><td class="info mono">${esc(p.info)}</td></tr>`).join('');
  if(follow){const w=$('tw');w.scrollTop=w.scrollHeight}
}
async function pollPackets(){
  try{
    const r=await fetch('/api/packets?since='+lastId);const arr=await r.json();
    if(arr.length){
      arr.forEach(p=>{lastId=Math.max(lastId,p.id);packets.push(p);
        if(!known.has(p.proto)){known.add(p.proto);
          const o=document.createElement('option');o.value=o.textContent=p.proto;$('pf').appendChild(o)}});
      if(packets.length>2000)packets=packets.slice(-2000);
      render();
    }
  }catch(e){}
}
async function pollStats(){
  try{renderStats(await (await fetch('/api/stats')).json())}catch(e){$('state').textContent='Disconnected'}
}

/* ---------- detail drawer ---------- */
$('rows').addEventListener('click',async e=>{
  const tr=e.target.closest('tr');if(!tr)return;
  selected=+tr.dataset.id;render();
  const r=await fetch('/api/packet/'+selected);
  if(!r.ok){alert('That packet has left the buffer.');return}
  const p=await r.json();
  $('dTitle').textContent='Packet #'+p.id+' · '+p.proto;
  const f=[['Time',new Date(p.ts*1000).toLocaleString()],['Size',p.size+' bytes'],
    ['Source',p.src+(p.sport!=null?':'+p.sport:'')],['Destination',p.dst+(p.dport!=null?':'+p.dport:'')],
    ['MAC',p.src_mac+' → '+p.dst_mac],['TTL',p.ttl??'—'],['TCP flags',p.flags||'—'],
    ['Domain',p.domain||'—'],['Info',p.info],['Payload',p.payload||'—']];
  $('dList').innerHTML=f.map(([k,v])=>`<dt>${esc(k)}</dt><dd class="mono">${esc(v)}</dd>`).join('');
  $('dHex').textContent=p.hex;
  $('detail').classList.add('open');
});
$('closeDetail').onclick=()=>{$('detail').classList.remove('open');selected=null;render()};
document.addEventListener('keydown',e=>{if(e.key==='Escape')$('closeDetail').click()});

/* ---------- controls ---------- */
$('q').addEventListener('input',render);$('pf').addEventListener('change',render);
$('follow').onclick=()=>{follow=!follow;$('follow').textContent='Auto-scroll: '+(follow?'on':'off');
  $('follow').setAttribute('aria-pressed',follow)};
$('pauseBtn').onclick=async()=>{await fetch('/api/pause',{method:'POST'});pollStats()};
$('clearBtn').onclick=async()=>{await fetch('/api/clear',{method:'POST'});packets=[];lastId=0;render();pollStats()};
addEventListener('resize',pollStats);

setInterval(pollStats,1000);setInterval(pollPackets,1000);pollStats();pollPackets();
