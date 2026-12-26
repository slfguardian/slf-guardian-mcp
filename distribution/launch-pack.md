# SLF Guardian — launch pack (clean, Dec 2026)

Not: x402/stablecoin ödeme modeli kapatıldı. Ücretsiz API anahtarı (ayda 500 kontrol) ve Polar kart planları (Starter $9/ay 2.000 kontrol, Team $19/ay 10.000 kontrol) kullanılır.

- Ücretsiz anahtar: `POST https://slfguardian.com/v1/keys` (boş gövde, kayıt yok)
- Uzak MCP: `https://mcp.slfguardian.com/mcp` (anahtarsız IP başına günde 50 deneme çağrısı)
- Planlar: https://slfguardian.com/api
- Paket Guard: https://slfguardian.com/package-guard

## Show HN başlığı

Show HN: Security checks an AI agent runs before it acts (MCP + free API key)

## Kısa anlatım

SLF Guardian, ajanların işlem yapmadan önce çağırdığı bir güvenlik kontrol sunucusudur: paket, komut, komut istemi, kod, alan adı, site, MCP sunucusu ve veri sızıntısı kontrolü. Sekiz araç `pass`, `warn`, `review` veya `block` döndürür. Ücretsiz API anahtarı ayda 500 kontrol içerir; ücretli planlar Polar üzerinden kartla satılır.

## X / kısa gönderi

Ajanınız paket kurmadan, komut çalıştırmadan veya bir sayfaya güvenmeden önce SLF Guardian'a sorabilir. 8 araç, tek karar: pass / warn / review / block. Ücretsiz anahtar: https://slfguardian.com/api · MCP: https://mcp.slfguardian.com/mcp
