# Arkhe Evidence Platform

Demo do Track 1 do Hack Brasil. O simulador gera um Pix e um split fictícios. A API autentica os webhooks, emite recibos assinados com ML-DSA-65 e exporta um pacote OVB verificável por CLI ou no navegador offline.

A [demo pública em arkhe.computer](https://arkhe.computer/evidence/) inclui o botão **Testar exemplo Pix**, um verificador para seus próprios arquivos OVB e uma simulação de adulteração. Abra a página uma vez para disponibilizá-la offline.

## Começar

Requer Rust 1.96+, Node.js 22.13+, pnpm 11 e o CLI wasm-bindgen 0.2.126.

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.126 --locked
pnpm install --frozen-lockfile
pnpm build
pnpm demo
pnpm preview
```

Abra [o verificador local](http://127.0.0.1:4173), selecione `demo.ovb` e cole o fingerprint impresso por `pnpm demo`. Clique em **Verificar pacote**. O resultado esperado é **PASS**, com 44 checagens, dois recibos e as provas de inclusão no MMR. Clique em **Simular adulteração** para alterar um byte em memória e obter **FAIL** na fase 5. Também é possível selecionar o arquivo `demo-tampered.ovb` gerado pelo script.

Quando aparecer **Disponível offline**, você pode desligar a rede, recarregar a página e verificar novamente. A página e o módulo WASM são servidos pelo cache local. A verificação não envia o pacote à API.

## Rodar manualmente

Inicie a API em um terminal com `pnpm dev:api`. Em outro terminal, execute:

```sh
cargo run --locked --release -p evidence-cli -- emit --amount 100000 --pix
cargo run --locked --release -p evidence-cli -- emit --amount 50000 --pix --split percent:10
cargo run --locked --release -p evidence-cli -- export --out demo.ovb
cargo run --locked --release -p evidence-cli -- verify demo.ovb
```

O fingerprint está em `GET http://127.0.0.1:3000/health`. Use `verify demo.ovb --issuer <fingerprint> --verifier apps/verifier-web/src/wasm/evidence_wasm_bg.wasm` para conferir a identidade esperada e exigir que o WASM do pacote seja idêntico ao arquivo indicado. `verify` retorna código 1 em caso de falha.

A API manual guarda o histórico e as chaves de demonstração em `.state/track1.sqlite`. Use `ARKHE_DB` para escolher um histórico novo. O script `pnpm demo` usa um banco temporário isolado e exporta sempre dois recibos. O diretório [demo](demo/) também inclui pacotes prontos para ensaiar sem iniciar a API.

## Escopo do veredito

O pacote comprova a integridade dos recibos assinados e sua inclusão no snapshot do histórico. O fingerprint obtido por canal independente vincula a chave ao emissor esperado. O perfil aceita exclusivamente eventos do simulador e marca a reconciliação como simulada. A demo roda em loopback e usa uma credencial HMAC de desenvolvimento, substituível por `SIMULATOR_SECRET` no CLI e na API.

## Testes e roteiro

```sh
pnpm test
pnpm test:e2e
```

Os testes de navegador usam Google Chrome instalado e o build de produção. Consulte [arquitetura](docs/architecture.md), [contrato da API](docs/api-spec.yaml), [fases de verificação](docs/verify-flow.md), [roteiro da demo](demo/demo-script.md) e [pitch em 10 slides](demo/pitch-deck.md).
