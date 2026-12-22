# kijiji stift-iconen — functies & iconen-overzicht

> Bron: `docs/planning/FEATURE_EXPANSION_ROADMAP.md` (MVP 1.0 + Release 1.1/1.2/2.0) en `docs/design/DESIGN.md`.
> Status: **220 iconen** in `svg-stift/` (bron in `svg-lijn/`) — 163 zelf getekend (incl. `kijiji-k`, `ostrich`, `ostrich-head`, `ostrich-running`), 57 op basis van Tabler Icons (MIT, omgezet naar stift; label `tabler` in de catalogus).
> Overzicht: `catalogus.html` · Onderhoud: `tools/README.md`.

## 1. Per tab: functies → iconen

| Tab / functie | Iconen |
| :--- | :--- |
| **Home** — wallet-widget, agenda, events, BTC-prijs, nieuws, My Shop | wallet, calendar, calendar-check, clock, eye / eye-off, trending-up, newspaper, pos |
| **Market** — deals, producten, merchants, favorieten, DM verkoper, betalen, bestellen (R1.1) | market-stall, percent, tag, hourglass, verified, bookmark, heart, star, chat-bubble, bolt, grid, list, filter, search, shopping-cart, shopping-bag, package, groceries + alle eten-iconen als productcategorie |
| **Classroom** — lessen, audio, PDF, quiz, Q&A, huiswerk, certificaat, drip-unlock, fork/vertaling | book, chalkboard, file, headphones, play / pause, rewind-15 / forward-15, download, upload, quiz, help-circle, clipboard-check, checklist, microphone, add-photo, paperclip, certificate, medal, lock-open / padlock, fork, translate, sync |
| **Townsquare** — kanalen, International, DM's, reacties, zaps, melden, dempen | megaphone, hash, globe, mail, chat-bubble, reply, repost, heart, thumbs-up, smile, bolt, bookmark, pin, image, calendar, flag, block, volume-off, compose |
| **Wallet** — saldo, scan/betalen, ontvangen, contacten, geschiedenis, bon, calculator, POS | bitcoin, arrow-up / arrow-down, qr-scan, qr-code, contacts, history, receipt, calculator, swap, pos, display, dialpad, backspace, coins, banknote, warning |
| **Settings** — profiel, backup, PIN/biometrie, relays, community, personeel/rollen, taal, thema, data-saver | person, id-card, key, shield, fingerprint, padlock, relay, people, person-plus, user-shield, crown, translate, bell, moon / sun, palette, plug (NWC), signal-low, battery-low, logout, trash |
| **Rollen & doelgroepen** — chief/bestuur, bezoeker (Visitor), moeders-programma, merchant/keuken | chief, crown, tourist, mother, baby, pacifier, baby-bottle, stroller, chef-hat, gavel (moderatie) |
| **Workshop** (R1.1) — tool-hub, BTCmap, call-links, AI-assistent | hammer, robot, sparkle, lightbulb, map, video, wrench, external-link |
| **Toekomstige ruimtes & ambacht** — tuin, keuken-café, gereedschapsbieb, naaien | sprout, tree, coffee, cutlery, wrench, scissors, needle-thread, shirt |
| **Beloningen & reputatie** | gift, trophy, medal, certificate, star, coins, verified |
| **Release 2.0** — Chama-spaargroepen, sponsorportaal, live-audio | piggy-bank, handshake, microphone, radio, volume |
| **Categorieën (markt/diensten)** | eten: groceries, basket, bread, cheese, milk, egg, sugar, salt, flour-sack, maize, banana, apple, carrot, lemon, pepper, mushroom, fish, meat, soup · huis: home-heart, tv, antenna, radio, laptop, mouse, printer, fridge, bed, droplet, flame · vervoer: bike, motorbike, bus, car, truck, tractor · zorg/vrije tijd: pill, first-aid, stethoscope, paw, music, football |

## 2. Mogelijke volgende batch

Rijst/zak, olie-fles, tomaat, ui, kip, avocado · wasmachine, zonnepaneel, lamp, waterkraan · telefoontje-bellen, kaart-betalen · kind/schooltas, luier · `tabler`-iconen die het vaakst gebruikt worden vervangen door zelfgetekende versies (meer kijiji-karakter).

## 3. Werkwijze nieuw icoon

Zie `tools/README.md`: zelf tekenen in `svg-lijn/` (voorkeur) of tijdelijk uit Tabler via `tools/tabler-imports.txt`, daarna `tools/build.ps1`.
