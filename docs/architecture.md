# Arquitetura do Track 1

1. O CLI simula um evento em centavos de BRL e calcula HMAC-SHA256 sobre o JSON bruto.
2. A API Express valida o HMAC antes de interpretar os dados. A ponte local por subprocesso repassa os bytes via stdin ao core, que autentica novamente, valida a estrutura e classifica a reconciliação como sintética.
3. O core deriva pseudônimos BLAKE3 com chave separada e escopo por recibo e campo. Serializa o payload com chaves de mapa em ordem canônica e o assina em contexto ML-DSA-65 exclusivo.
4. A API insere o recibo e seu digest em uma transação SQLite que serializa escritores. O ID do evento tem índice único. O banco guarda chaves de demo, recibos, índices e raízes, sem guardar webhooks nem seus identificadores Pix brutos.
5. O export captura todos os recibos de um snapshot e escreve um ZIP OVB. O manifesto determinístico autentica inventário, política, algoritmo, chave, raiz MMR e digest WASM. O ID é BLAKE3 sobre o manifesto sem o campo `bundle_id`.
6. O CLI e o Web Worker chamam o mesmo verificador Rust. O navegador executa seu próprio WASM instalado, confere o digest assinado do WASM empacotado e processa o OVB sem upload.

O perfil MMR reutiliza `arkhe-rbb-mmr-v3` de `verification/crates/arkhe-verify-core/src/rbb/mmr.rs` (revisão `2ef736b0b0ce4ee23f5f16cf19c8317b6986a37d`). A raiz vincula a contagem, índices, ordem e picos. O journal transporta as provas de inclusão no snapshot. A demo mantém o histórico local append-only e cada pacote valida um snapshot individual.

O limite é de 128 recibos e 16 MiB por pacote. O importador controla caminhos, quantidade e tamanho de entradas antes de verificar assinaturas. O perfil de demonstração usa chave persistida localmente e não inclui atestação TEE, ancoragem em Bitcoin ou integrações comerciais.

O formato Track 1 v1 usa um envelope com payload, digest e assinatura separados. A API, o CLI e o navegador compartilham esse perfil. O algoritmo e o contexto de cada assinatura são verificados no core.
