import React, { useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import sampleUrl from '../../../demo/demo.ovb?url';
import sampleNotes from '../../../demo/samples.md?raw';
import './style.css';

const phases = [
  'Estrutura ZIP', 'Leitura do manifesto', 'Assinatura do manifesto', 'Identidade do pacote',
  'Integridade dos arquivos', 'Verificador WASM', 'Política de evidência', 'Assinaturas dos recibos',
  'Inclusão no MMR', 'Veredito final',
];
const currency = new Intl.NumberFormat('pt-BR', { style: 'currency', currency: 'BRL' });
const maximum = 16 * 1024 * 1024;
const sampleIssuer = sampleNotes.match(/blake3:[a-f0-9]{64}/)[0];

function Receipt({ receipt, proof }) {
  return <details>
    <summary><strong>{receipt.payment_method}</strong> · {currency.format(receipt.amount / 100)}
      {' · '}{receipt.event_type === 'SPLIT_EXECUTED' ? 'Split simulado' : 'Liquidação simulada'}</summary>
    <dl>
      <dt>Recibo</dt><dd><code>{receipt.receipt_id}</code></dd>
      <dt>Observado em</dt><dd>{new Date(receipt.observed_at * 1000).toLocaleString('pt-BR')}</dd>
      <dt>Reconciliação</dt><dd>Fonte simulada</dd>
      {receipt.split_percent && <><dt>Split</dt><dd>{receipt.split_percent}% · {currency.format(receipt.split_amount / 100)}</dd></>}
      {receipt.end_to_end_id_digest && <><dt>End-to-end pseudonimizado</dt><dd><code>{receipt.end_to_end_id_digest}</code></dd></>}
      {receipt.txid_digest && <><dt>TXID pseudonimizado</dt><dd><code>{receipt.txid_digest}</code></dd></>}
      <dt>Inclusão MMR</dt><dd>Folha {proof.leaf_index + 1} de {proof.leaf_count} · {proof.siblings.length} {proof.siblings.length === 1 ? 'irmão' : 'irmãos'} · {proof.other_peaks.length} {proof.other_peaks.length === 1 ? 'outro pico' : 'outros picos'}</dd>
    </dl>
    <details><summary>Inspecionar prova</summary><pre>{JSON.stringify({
      leaf_index: proof.leaf_index, leaf_count: proof.leaf_count,
      siblings: proof.siblings.map(hex), other_peaks: proof.other_peaks.map(hex),
    }, null, 2)}</pre></details>
  </details>;
}

function hex(bytes) {
  return bytes.map(byte => byte.toString(16).padStart(2, '0')).join('');
}

function App() {
  const [file, setFile] = useState(null);
  const [issuer, setIssuer] = useState('');
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [offline, setOffline] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [tampered, setTampered] = useState(false);
  const worker = useRef(null);
  const timer = useRef(null);
  const input = useRef(null);

  useEffect(() => {
    if (!import.meta.env.DEV && 'serviceWorker' in navigator) {
      navigator.serviceWorker.register(new URL('sw.js', document.baseURI))
        .then(() => navigator.serviceWorker.ready)
        .then(() => setOffline(true)).catch(() => {});
    }
    return () => { clearTimeout(timer.current); worker.current?.terminate(); };
  }, []);

  function select(candidate) {
    if (!candidate || busy) return;
    setResult(null);
    setTampered(false);
    if (!candidate.name.toLowerCase().endsWith('.ovb') || candidate.size === 0 || candidate.size > maximum) {
      setFile(null);
      setError('Selecione um arquivo .ovb de até 16 MiB.');
      return;
    }
    setError('');
    setFile(candidate);
  }

  async function trySample() {
    setBusy(true);
    setResult(null);
    setError('');
    try {
      const response = await fetch(sampleUrl);
      if (!response.ok) throw new Error('Pacote de exemplo indisponível.');
      const sample = new File([await response.blob()], 'exemplo-pix.ovb');
      setFile(sample);
      setIssuer(sampleIssuer);
      verify(false, sample, sampleIssuer);
    } catch {
      setBusy(false);
      setError('Não foi possível abrir o pacote de exemplo.');
    }
  }

  function verify(tamper = false, candidate = file, fingerprint = issuer) {
    if (!candidate || busy) return;
    const pin = fingerprint.trim();
    if (pin && !/^blake3:[a-f0-9]{64}$/.test(pin)) {
      setError('Use o fingerprint completo no formato blake3: seguido de 64 caracteres hexadecimais.');
      return;
    }
    setBusy(true);
    setError('');
    setResult(null);
    setTampered(tamper);
    function finish(event) {
      clearTimeout(timer.current);
      setBusy(false);
      if (event.error) setError(event.error);
      else setResult(event);
    }
    try {
      worker.current ??= new Worker(new URL('./verify.worker.js', import.meta.url), { type: 'module' });
      worker.current.onmessage = ({ data }) => finish(data);
      worker.current.onerror = () => {
        worker.current?.terminate();
        worker.current = null;
        finish({ error: 'Falha no processo de verificação local.' });
      };
      timer.current = setTimeout(() => {
        worker.current?.terminate();
        worker.current = null;
        finish({ error: 'A verificação excedeu 30 segundos.' });
      }, 30_000);
      worker.current.postMessage({ file: candidate, issuer: pin, tamper });
    } catch {
      finish({ error: 'Não foi possível iniciar o Web Worker.' });
    }
  }

  const report = result?.report;
  return <>
    <header><a className="brand" href="/" aria-label="Página inicial do Arkhe"><span className="mark" aria-hidden="true">A</span> ARKHE <span className="brand-product">Evidence</span></a>
      <span className="tag">TRACK 01 · HACK BRASIL</span></header>
    <main>
      <section className="intro">
        <p className="eyebrow">RECIBOS PÓS-QUÂNTICOS · ML-DSA-65</p>
        <h1>Verificador de evidências</h1>
        <p>Valide recibos de pagamentos simulados, suas assinaturas e a inclusão no histórico. A verificação acontece neste navegador.</p>
        {offline && <span className="offline">● Disponível offline</span>}
      </section>

      <div className="grid">
        <section className="panel" aria-labelledby="package-heading">
          <p className="eyebrow">01 / ENTRADA</p><h2 id="package-heading">Pacote de evidências</h2>
          <div className={dragging ? 'drop active' : 'drop'}
            onDragOver={event => { event.preventDefault(); setDragging(true); }}
            onDragLeave={() => setDragging(false)}
            onDrop={event => { event.preventDefault(); setDragging(false); select(event.dataTransfer.files[0]); }}>
            <input ref={input} type="file" accept=".ovb" aria-label="Pacote OVB" hidden
              onChange={event => { select(event.target.files[0]); event.target.value = ''; }} />
            <button className="choose" type="button" disabled={busy} onClick={() => input.current.click()}>Selecionar pacote .ovb</button>
            <small>{file ? `${file.name} · ${Math.ceil(file.size / 1024)} KiB` : 'Ou arraste o arquivo para cá · até 16 MiB'}</small>
          </div>
          <label htmlFor="issuer">Fingerprint do emissor <span>opcional</span></label>
          <input id="issuer" className="pin" type="text" spellCheck="false" autoComplete="off" placeholder="blake3:…" value={issuer}
            disabled={busy} onChange={event => { setIssuer(event.target.value); setResult(null); setError(''); }} aria-describedby="issuer-help" />
          <small id="issuer-help">Use um fingerprint obtido por um canal independente.</small>
          <div className="actions">
            <button className="primary" disabled={!file || busy} onClick={() => verify()}>Verificar pacote</button>
            <button disabled={!file || busy || !report?.pass} onClick={() => verify(true)}>Simular adulteração</button>
          </div>
          <button className="sample" type="button" disabled={busy} onClick={trySample}>Testar exemplo Pix</button>
          <div role="status">{busy ? 'Verificando no navegador…' : ''}</div>
          {error && <p className="error" role="alert">{error}</p>}
        </section>

        <section className="panel" aria-labelledby="report-heading">
          <p className="eyebrow">02 / AUDITORIA</p><h2 id="report-heading">Trilha de verificação</h2>
          <div className="verdict" aria-live="polite">
            {report ? <>
              <strong className={report.pass ? 'pass' : 'error'}>{report.pass ? 'PASS' : 'FAIL'}</strong>
              <span>{report.steps_passed}/44 checagens · {result.elapsed} ms</span>
            </> : <span>Aguardando resultado</span>}
          </div>
          {tampered && report && <p className="hint">Adulteração de 1 byte em uma cópia do recibo.</p>}
          {report?.error && <p className="error">{report.error}</p>}
          <ol className="phases">{phases.map((phase, index) => {
            const status = report?.phases[index]?.status;
            return <li key={phase}><span>{phase}</span><span className={status === 'PASS' ? 'pass' : status === 'FAIL' ? 'error' : ''}>
              {status === 'SKIP' ? 'IGNORADA' : status ?? '—'}</span></li>;
          })}</ol>
        </section>
      </div>

      {report?.pass && <section className="panel evidence">
        <p className="eyebrow">03 / EVIDÊNCIAS</p><h2>Recibos verificados</h2>
        <p className="hint">{report.issuer_pinned ? (file?.name === 'exemplo-pix.ovb' && issuer.trim() === sampleIssuer ? 'Fingerprint do emissor de demonstração confirmado.' : 'Fingerprint do emissor confirmado.') : 'Assinaturas válidas para a chave incluída no pacote. A identidade do emissor aguarda confirmação independente.'}</p>
        <dl>
          <dt>Pacote</dt><dd><code>{report.bundle_id}</code></dd>
          <dt>Emissor</dt><dd><code>{report.issuer_fingerprint}</code></dd>
          <dt>Raiz MMR</dt><dd><code>{report.mmr_root}</code></dd>
        </dl>
        {report.receipts.map((receipt, index) => <Receipt key={receipt.receipt_id} receipt={receipt} proof={report.proofs[index]} />)}
      </section>}
      <footer>Track 1 · Ambiente de demonstração · Eventos sintéticos</footer>
    </main>
  </>;
}

createRoot(document.querySelector('#root')).render(<App />);
