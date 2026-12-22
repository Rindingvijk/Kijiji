<#
  Bouwt ../overzicht.html: canonieke definitief/ productie-set op echte formaten.
  Alle <img>-verwijzingen wijzen uitsluitend naar in Git opgenomen bestanden onder definitief/ en ../logo/.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$e = 'definitief'
$homeSlots = (1..7 | ForEach-Object {
  if ($_ -eq 6) {
    "<div class='app'><img src='$e/png/app-icoon-licht-128.png' width='60' alt='kijiji'><span>kijiji</span></div>"
  } else {
    "<div class='app'><i></i><span>app</span></div>"
  }
}) -join ''

$html = @"
<!DOCTYPE html><html lang="nl"><head><meta charset="utf-8"><title>kijiji &middot; definitief app-icoon overzicht</title><style>
 body{margin:0;font-family:Segoe UI,system-ui,sans-serif;background:#F7F1E8;color:#1E1512}
 header{background:#1E1512;color:#F7F1E8;padding:22px 40px;display:flex;gap:22px;align-items:center;border-bottom:6px solid #E5B22D}
 header img{width:120px;border-radius:14px} header h1{margin:0;font-size:22px} header p{margin:6px 0 0;font-size:13px;color:#cbb9a5}
 section{padding:24px 40px;border-bottom:1px solid #e6dccd} h2{margin:0;font-size:18px} .sub{margin:4px 0 16px;font-size:13px;color:#5D4B43}
 .hero{display:flex;gap:26px;align-items:flex-start} figure{margin:0;text-align:center} figcaption{font-size:12px;color:#7D6B62;margin-top:6px}
 .col{flex:1} .lbl{font-size:11px;color:#7D6B62;margin:4px 0 8px;text-transform:uppercase;letter-spacing:.04em}
 .scale{display:flex;align-items:flex-end;gap:14px;margin-bottom:18px;flex-wrap:wrap}
 .chk{background:repeating-conic-gradient(#ddd 0 25%,#fff 0 50%) 0 0/16px 16px;border-radius:10px} .chkd{background:#1E1512;border-radius:10px} .paper{background:#fff;border-radius:10px;padding:4px}
 .mocks{display:grid;grid-template-columns:1.25fr 1fr 1fr 1.1fr;gap:20px;margin-top:10px}
 .home{border-radius:22px;padding:16px 10px;display:grid;grid-template-columns:repeat(4,1fr);gap:12px 4px;min-height:150px}
 .home.light{background:linear-gradient(160deg,#9fc3e6,#5d86b8)} .home.dark{background:linear-gradient(160deg,#2b2d33,#0d0e10);grid-template-columns:repeat(3,1fr)}
 .home.android{background:linear-gradient(160deg,#3c4a3f,#1d2620);grid-template-columns:repeat(3,1fr)}
 .app{display:flex;flex-direction:column;align-items:center;gap:4px} .app span{font-size:10px;color:#fff} .app i{display:block;width:60px;height:60px;border-radius:14px;background:rgba(255,255,255,.35)}
 .iosdark{border-radius:14px;background:linear-gradient(160deg,#3a3a3c,#1c1c1e)} .iostint{border-radius:14px;background:linear-gradient(160deg,#3a3a3c,#1c1c1e);filter:grayscale(1) sepia(1) hue-rotate(160deg) saturate(1.6)}
 .ad{width:60px;height:60px;overflow:hidden;background:#E5B22D;position:relative} .ad img{position:absolute;width:91px;height:91px;left:-15.5px;top:-15.5px}
 .ad.circle{border-radius:50%} .ad.squircle{border-radius:32%} .ad.themed{background:#2f4a3a} .ad.themed img{filter:sepia(1) saturate(3) hue-rotate(60deg) brightness(1.1)}
 .notif{display:flex;align-items:center;gap:10px;background:#202124;color:#e8eaed;border-radius:16px;padding:12px 14px;font-size:12px} .notif b{font-weight:600}
 .tab{display:inline-flex;align-items:center;gap:8px;background:#fff;border-radius:8px 8px 0 0;padding:7px 12px;font-size:12px;box-shadow:0 1px 3px rgba(0,0,0,.15)}
 footer{padding:18px 40px;font-size:12px;color:#5D4B43}
</style></head><body>
<header><img src="../logo/kijiji_combined_v2.jpeg" alt="kijiji logo"><div><h1>kijiji &middot; definitief app-icoon</h1><p>De echte k uit ../logo/kijiji_combined_v2.jpeg &middot; canonieke productie-set in definitief/ (licht, donker, iOS, Android, Web &amp; Splash)</p></div></header>
<section>
 <h2>Definitief &middot; De losse k (zonder accenten)</h2><p class="sub">Canonieke productie-set uit definitief/ (inclusief Android adaptive, iOS 18 donker/getint, notificatie-icoon en web-favicons).</p>
 <div class="hero">
  <figure><img src="$e/svg/rounded-licht.svg" width="230" alt="licht"><figcaption>Licht</figcaption></figure>
  <figure><img src="$e/svg/rounded-donker.svg" width="230" alt="donker"><figcaption>Donker</figcaption></figure>
  <div class="col">
   <div class="lbl">Schaalbaarheid (64 &middot; 48 &middot; 32 &middot; 16 px)</div>
   <div class="scale"><img src="$e/png/app-icoon-licht-64.png" width="64" alt="licht 64"><img src="$e/png/app-icoon-licht-48.png" width="48" alt="licht 48"><img src="$e/png/app-icoon-licht-32.png" width="32" alt="licht 32"><img src="$e/png/app-icoon-licht-16.png" width="16" alt="licht 16">
     <img src="$e/png/app-icoon-donker-64.png" width="64" alt="donker 64"><img src="$e/png/app-icoon-donker-32.png" width="32" alt="donker 32"><img src="$e/png/app-icoon-donker-16.png" width="16" alt="donker 16"></div>
   <div class="lbl">Sticker los (transparant) &middot; Mono lijn / stempel &middot; Mono vol</div>
   <div class="scale"><img src="$e/png/sticker-op-licht-512.png" width="96" class="chk" alt="sticker op licht"><img src="$e/png/sticker-op-donker-512.png" width="96" class="chkd" alt="sticker op donker"><img src="$e/png/mono-lijn-bruin-1024.png" width="96" class="paper" alt="mono lijn"><img src="$e/png/mono-vol-bruin-1024.png" width="96" class="paper" alt="mono vol"></div>
  </div>
 </div>
 <div class="mocks">
  <div><div class="lbl">Thuisscherm (licht)</div><div class="home light">$homeSlots</div></div>
  <div><div class="lbl">iOS donker / getint</div><div class="home dark"><div class="app"><img src="$e/ios/AppIcon.appiconset/AppIcon-1024-dark.png" width="60" class="iosdark" alt="ios donker"><span>donker</span></div><div class="app"><img src="$e/ios/AppIcon.appiconset/AppIcon-1024-tinted.png" width="60" class="iostint" alt="ios getint"><span>getint</span></div><div class="app"><img src="$e/png/app-icoon-donker-128.png" width="60" alt="eigen donker"><span>eigen donker</span></div></div></div>
  <div><div class="lbl">Android adaptive &middot; themed</div><div class="home android">
    <div class="app"><div class="ad circle"><img src="$e/android/res/mipmap-xxxhdpi/ic_launcher_foreground.png" alt="android rond"></div><span>rond</span></div>
    <div class="app"><div class="ad squircle"><img src="$e/android/res/mipmap-xxxhdpi/ic_launcher_foreground.png" alt="android squircle"></div><span>squircle</span></div>
    <div class="app"><div class="ad circle themed"><img src="$e/android/res/mipmap-xxxhdpi/ic_launcher_monochrome.png" alt="android themed"></div><span>themed</span></div></div></div>
  <div><div class="lbl">Melding (donker thema)</div><div class="notif"><img src="$e/android/res/drawable-xxxhdpi/ic_stat_kijiji.png" width="20" alt="melding"><b>kijiji</b><span>Nieuwe zap ontvangen &middot; 2100 sats</span></div>
    <div class="lbl" style="margin-top:14px">Browser-tab</div><div class="tab"><img src="$e/web/favicon-32.png" width="16" alt="favicon"><span>kijiji &middot; community</span></div></div>
 </div>
</section>
<footer>Kleurpalet: Kijiji Mustard #E5B22D &middot; Espresso #1E1512 &middot; Stickerwit #FFFFFF &middot; opnieuw bouwen: design/app-icon/tools/build.ps1</footer>
</body></html>
"@
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText((Join-Path $root 'overzicht.html'), $html.Replace("`r`n", "`n"), $utf8NoBom)
'overzicht.html klaar'
