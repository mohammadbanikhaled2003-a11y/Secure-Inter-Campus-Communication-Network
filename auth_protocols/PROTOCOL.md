# Authentication Protocol Specification — Group 06

- **KDC:** `10.6.1.20:8800` (TCP)
- **Service (`web-hq`):** `10.6.1.10:8801` (TCP)
- **Freshness window:** $\pm 30$ seconds + replay cache `(user, ts, nonce)`
- **Encryption:** AES-256-GCM (AEAD with AAD tags)
- **Key derivation:** HKDF-SHA256

## Message Sequence

1. **AS Exchange**
   - $C \rightarrow KDC: \{\text{AS\_REQ},\ \text{user},\ N_1\}$
   - $KDC \rightarrow C: \{\text{TGT}=E_{K_{TGS}}(\text{user}, K_{C,TGS}, exp),\ E_{K_C}(K_{C,TGS}, N_1, exp)\}$

2. **TGS Exchange**
   - $C \rightarrow KDC: \{\text{TGS\_REQ},\ \text{TGT},\ E_{K_{C,TGS}}(\text{user}, ts_1, N_2),\ \text{service},\ N_2\}$
   - $KDC \rightarrow C: \{\text{ST}=E_{K_S}(\text{user}, \text{service}, K_{C,S}, exp),\ E_{K_{C,TGS}}(K_{C,S}, \text{service}, N_2, exp)\}$

3. **AP Exchange (Mutual Authentication)**
   - $C \rightarrow S: \{\text{AP\_REQ},\ \text{ST},\ E_{K_{C,S}}(\text{user}, ts_2, N_3)\}$
   - $S \rightarrow C: \{\text{OK},\ E_{K_{C,S}}(ts_2, \text{"web-hq-ok"})\}$

## Replay Attack & Fix
- **Weak mode (`--weak`, T12a):** skips timestamp window and replay cache checks; replaying a captured `AP_REQ` succeeds.
- **Hardened mode (T12b):** enforces `|now - ts| <= 30` and rejects any repeated `(user, ts, nonce)` tuple.
