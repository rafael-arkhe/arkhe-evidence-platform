# Verificação OVB

| Fase | Passos | Checagens |
|---|---:|---|
| 1. ZIP | 3 | Arquivo aberto e não vazio, inventário ZIP permitido e presença de recibos |
| 2. Manifesto | 4 | Manifesto lido, timestamp, limite da contagem e versão |
| 3. Assinatura | 5 | Presença, algoritmo, tamanho, chave pública e assinatura ML-DSA-65 |
| 4. Identidade | 4 | CBOR determinístico, BLAKE3, sintaxe do ID e recomputação sem o próprio ID |
| 5. Integridade | 5 | Política, journal, inventário de recibos, inventário assinado e integridade de arquivos |
| 6. WASM | 4 | Cabeçalho e limites, tamanho, digest e comparação com o verificador instalado quando fornecido |
| 7. Política | 5 | Versões, fases obrigatórias, limiares, algoritmo e classe |
| 8. Recibos | 6 | Contagem, assinaturas, digests do payload, pseudônimos, reconciliação e regras do evento |
| 9. MMR | 4 | Perfil, ordem, raiz e todas as provas de inclusão |
| 10. Veredito | 4 | Fases anteriores, pacote não vazio, condição do fingerprint e limiar |
| **Total** | **44** | |

A primeira falha encerra a verificação. As fases posteriores ficam marcadas como ignoradas. Alterações com ZIP regravado em um recibo, na assinatura do manifesto ou no WASM devem falhar nas fases 5, 3 ou 6, respectivamente. Um manifesto estruturalmente ilegível é rejeitado na fase 2.

Os contextos de assinatura são `arkhe-track1/receipt/v1` e `arkhe-track1/manifest/v1`. O fingerprint é BLAKE3 sobre os bytes da chave pública ML-DSA-65. Um fingerprint ausente permite verificar a assinatura contra a chave embutida e produz um resultado com `issuer_pinned=false`.
