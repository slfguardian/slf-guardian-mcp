# Lansman paketi — SLF Guardian MCP

Hazır metinler. Kopyala, hesabından yayınla. Her metin tek başına duruyor;
başka bir yazıya gönderme yapmıyor.

Ürün tek cümle: **Ajanın eyleme geçmeden önce sorduğu güvenlik kontrolü.**
Altı tool: `audit_code`, `check_package`, `check_prompt`, `check_command`,
`check_domain`, `scan_site`. Uç nokta: `https://mcp.slfguardian.com/mcp`.
Ücretsiz API anahtarı ayda 500 kontrol içerir; x402 çağrıları çağrı başına 0.005–0.05 USDC, araca göre (Base).

---

## 1. Show HN

**Başlık:** Show HN: Security checks an AI agent runs before it acts (MCP, x402)

**Gövde:**

A coding agent will happily `pip install` a package that does not exist, run a
`curl | bash` from a README, or follow instructions hidden in a web page. The
failure is not that it is wrong — it is that it acted.

SLF Guardian is a remote MCP server with six checks an agent can call before it
acts:

- `audit_code` — static audit of a snippet or up to 40 files (RCE patterns,
  exfiltration of env vars and credential files, reverse shells, base64
  payloads, hard-coded secrets, install hooks, typo-squatted package names)
- `check_package` — is this PyPI/npm package real, maintained, unyanked
- `check_prompt` — does this text/HTML/URL contain instructions aimed at the agent
- `check_command` — shell/SQL risk before execution
- `check_domain` — age, resolution, reputation
- `scan_site` — passive outside-in look at a site

Nothing is executed and nothing submitted is stored. Each call returns a verdict
(`pass`/`warn`/`review`/`block`), severity counts and line-numbered findings, so
the agent can stop instead of guessing.

Access is the interesting part: no signup and no API key. The endpoint speaks
x402 — an unpaid call returns 402 with the payment terms, the agent signs an
EIP-3009 authorization for 0.005–0.05 USDC (depending on the tool) on Base, retries the same request and gets
the result plus the settlement tx hash. There are free API keys with 500 checks per month
so a review or a demo costs nothing. Failed calls are never charged, and
the same payment signature is never charged twice.

Client-agnostic: it is plain streamable-http MCP, and there is a Python stdio
client on PyPI (`slf-guardian-mcp`) and a Node one on npm for clients that only
launch a command.

Happy to answer anything about the x402 side or the checks themselves.

- https://slfguardian.com/api
- https://github.com/slfguardian/slf-guardian-mcp

---

## 2. r/mcp

**Başlık:** I built an MCP server that agents call *before* they act — six safety checks, pay per call with x402

**Gövde:**

Most MCP servers give an agent a new ability. This one gives it a second
thought.

Six tools, one question each: is this code, package, prompt, command, domain or
site safe to proceed with? Static analysis only — nothing runs, nothing is
stored. The response carries a verdict (`pass`/`warn`/`review`/`block`) plus
findings with line numbers, so the agent has something concrete to halt on
instead of a vague warning.

The part I would most like feedback on is the access model. Instead of an API
key and a billing account, the endpoint is x402: an unpaid call returns 402 with
the terms, the agent pays 0.005–0.05 USDC (depending on the tool) on Base and retries. Free API keys include 500 checks per month,
no signup. That means an agent can discover the server, try it
and pay for it without a human creating an account.

Setup is one line in any client:

```json
{ "mcpServers": { "slf-guardian": { "command": "npx", "args": ["-y", "slf-guardian-mcp"] } } }
```

or `claude mcp add slf-guardian -- npx -y slf-guardian-mcp`.

Discovery: https://mcp.slfguardian.com/.well-known/x402 · repo:
https://github.com/slfguardian/slf-guardian-mcp

What would you want checked before your agent runs something? I would rather add
the checks people actually hit than guess.

---

## 3. X / Twitter thread

1/ An agent will `pip install` a package that does not exist, run `curl | bash`
from a README, and follow instructions hidden in a web page. The bug is not that
it is wrong — it is that it acted.

2/ So I built the check it runs first. Six tools over MCP: code audit, package
vetting, prompt-injection detection, command risk, domain trust, passive site
scan. Verdict + findings, nothing executed, nothing stored.

3/ Access is x402: no signup, no key. Unpaid call → 402 with terms → agent pays
0.005–0.05 USDC (depending on the tool) on Base → result + tx hash. Free API keys include 500 checks per month.

4/ One line in any client:
`claude mcp add slf-guardian -- npx -y slf-guardian-mcp`

5/ Try it and tell me what your agent should have checked:
https://slfguardian.com/api

---

## 4. dev.to / Medium

**Başlık:** What an agent should check before it acts (and how to make the check payable)

**Outline:**

- The three failures that cost real money: hallucinated package names, install
  scripts from untrusted READMEs, instructions hidden in fetched content.
- Why "the model should be careful" is not a control: the policy has to live
  somewhere the agent can call.
- Designing the six checks: verdict vocabulary, why `review` exists next to
  `warn`, why findings carry line numbers, why nothing is stored.
- Making it payable without a signup: x402 on Base, 402 + PAYMENT-REQUIRED,
  EIP-3009 authorization, idempotency by signature, no charge on failure.
- What honest limits look like: a pass is not proof of safety, and a timeout is
  not a pass.
- Install snippets for Claude Code, Cursor, VS Code; free trial; links.

---

## 5. Bülten / topluluk pitch (kısa e-posta)

**Konu:** A pre-action security check for agents, payable per call with x402

Merhaba,

Kısa bir öneri: ajanlar eyleme geçmeden önce çağırabileceği bir güvenlik
kontrolü — kod denetimi, paket doğrulama, prompt injection, komut riski, domain
ve pasif site taraması. Altı MCP tool, hepsi statik; hiçbir şey çalıştırılmıyor,
hiçbir şey saklanmıyor.

İlginç kısmı ödeme modeli: kayıt yok, API anahtarı yok. Uç nokta x402 konuşuyor;
ödemesiz çağrı 402 ile şartları döndürüyor, ajan Base'de araca göre 0.005–0.05 USDC ödeyip aynı
çağrıyı tekrarlıyor. Ücretsiz API anahtarı ayda 500 kontrol içerir; denemek için kayıt
gerekmiyor.

Uç nokta: https://mcp.slfguardian.com/mcp
Keşif: https://mcp.slfguardian.com/.well-known/x402
Repo: https://github.com/slfguardian/slf-guardian-mcp

Okuyucularına uygun görürsen, denemeleri için tek satır kurulum yeterli:
`claude mcp add slf-guardian -- npx -y slf-guardian-mcp`

---

## Yayın kontrol listesi

- [ ] npm paketi yayınlandı mı? (`npx -y slf-guardian-mcp` gerçekten çalışıyor mu)
- [ ] Gönderiden önce `curl -s https://mcp.slfguardian.com/status` → 200
- [ ] `tools/list` cevap veriyor mu
- [ ] Ücretsiz kota gerçekten 200 dönüyor mu (`X-SLF-Free-Trial: true`)
- [ ] HN: "Show HN" kuralı gereği yorumlara 3 saat içinde cevap ver
- [ ] Her metinde tek bir çağrı (call to action) var, linkler ölçülebilir
