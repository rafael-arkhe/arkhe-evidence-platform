# Pitch · Hack Brasil

1. **Arkhe Evidence** — Recibos de pagamento que um auditor consegue verificar offline.
2. **O problema** — A evidência costuma ficar restrita ao sistema de origem.
3. **O pacote** — Um arquivo carrega recibos, política, manifesto assinado e provas.
4. **Entrada autenticada** — Pix e split sintéticos entram por webhook com HMAC.
5. **Minimização** — IDs Pix viram pseudônimos BLAKE3 com chave e escopo por recibo.
6. **Assinaturas** — O core usa ML-DSA-65 em contextos separados para recibo e manifesto.
7. **Histórico** — A raiz MMR vincula a ordem e a quantidade, com prova de inclusão por recibo.
8. **Demonstração** — O navegador offline executa 44 checagens e retorna PASS.
9. **Adulteração** — Um byte alterado gera FAIL e localiza o arquivo divergente.
10. **O que a demo prova** — Integridade, vínculo à chave e inclusão no snapshot para eventos simulados.
