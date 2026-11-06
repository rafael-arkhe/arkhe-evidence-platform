# Roteiro de cinco minutos

Prepare antes da sessão com `pnpm build` e `pnpm preview`. Deixe `demo.ovb` e `demo-tampered.ovb` à mão após uma execução de `pnpm demo`. Para ensaiar sem iniciar a API, use os [pacotes de exemplo](samples.md).

- **0:00–0:45** · Apresente o problema de transportar evidência de um pagamento para um auditor independente.
- **0:45–1:45** · Rode `pnpm demo`. Mostre os dois eventos fictícios, a raiz do histórico e o fingerprint. O fluxo emite R$ 1.000 e depois um split de 10% sobre R$ 500.
- **1:45–2:45** · Abra a página local, aguarde **Disponível offline**, desligue a rede e recarregue. Abra o OVB, cole o fingerprint e verifique. Mostre **44/44**.
- **2:45–3:30** · Abra o segundo recibo. Mostre o split de R$ 50, os pseudônimos e a folha 2 de 2 no MMR.
- **3:30–4:15** · Clique em **Simular adulteração**. Mostre **FAIL** na fase 5 e o caminho `receipts/0.cbor`.
- **4:15–5:00** · Explique a fronteira do resultado. A chave assinou os recibos do simulador e o pacote comprova sua inclusão no snapshot.

Se o navegador estiver indisponível, use `cargo run --locked --release -p evidence-cli -- verify demo.ovb` e repita com `demo-tampered.ovb`. O segundo comando deve sair com código 1.
