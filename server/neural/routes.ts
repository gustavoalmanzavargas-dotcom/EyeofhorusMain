// Neural engine HTTP API. Uniform triage surface usable by Cyverax Horus Shield
// itself, Horus Support ticketing and every other Cyverax Nova app:
// POST /api/neural/triage with any alert/ticket/event-shaped record
// returns severity 1-10; 1-6 is auto-handled by the AI, 7+ escalates to
// Gustavo with full context. Operator JWT or an ingestion API key
// (scope 'ingest'/'neural') may call the scoring/triage endpoints.
import crypto from 'crypto';
import {
  initNeural, neuralStatus, trainAll, trainAnomaly, scoreEvent, scoreFile,
  escalate, addFeedback, feedbackForAlert, anomalyScan, complianceSuggestion,
  getNeuralState, logAction, harvestRealSamples, datasetSummary, driftReport,
  rollbackModel, modelVersions, evaluationProbes, driftCheck,
  severityCalibration, parseDispositionLabel, listFeedback,
  resolveFeedbackConflict, retractFeedback, whiteNoiseStatus, type NeuralContext,
} from './engine';
import { extractFileFeatures, extractEventFeatures } from './features';
import { CHECK_BY_ID } from '../complianceCatalog';
import { clampLimit, decodeBase64Capped } from '../security';
import { sharedPipeline, SharedPipelineFullError, SharedPipelineTimeoutError } from '../nova/sharedPipeline';

// Phase 30: triage + score batches run on the SHARED Nova Engine
// BoundedPipeline (vendored @cyverax/nova-engine v0.2.2) instead of
// the in-tree queue / sequential loop. Bounded concurrency,
// reject-policy backpressure (honest 429), queue-wait timeout with
// cancel-before-start, results in request order.
const triageQueue = sharedPipeline({
  name: 'neural-triage',
  concurrency: Math.max(1, Number(process.env.NOVA_TRIAGE_CONCURRENCY) || 4),
  capacity: Math.max(16, Number(process.env.NOVA_TRIAGE_MAX_QUEUE) || 1024),
  queueTimeoutMs: Math.max(1000, Number(process.env.NOVA_TRIAGE_QUEUE_TIMEOUT_MS) || 60000),
});
const scoreQueue = sharedPipeline({
  name: 'neural-score',
  concurrency: Math.max(1, Number(process.env.NOVA_SCORE_CONCURRENCY) || 4),
  capacity: Math.max(16, Number(process.env.NOVA_SCORE_MAX_QUEUE) || 1024),
  queueTimeoutMs: Math.max(1000, Number(process.env.NOVA_SCORE_QUEUE_TIMEOUT_MS) || 60000),
});

const MAX_FILE_BYTES = 16 * 1024 * 1024;

function decodeFile(body: any): Buffer | null {
  // Phase 40: cap from the encoded length BEFORE decoding allocates;
  // the plain-content path gets the same byte cap (it had none).
  if (typeof body?.contentBase64 === 'string')
    return decodeBase64Capped(body.contentBase64, MAX_FILE_BYTES);
  if (typeof body?.content === 'string') {
    if (Buffer.byteLength(body.content, 'utf8') > MAX_FILE_BYTES) return null;
    return Buffer.from(body.content, 'utf8');
  }
  return null;
}

export function registerNeuralRoutes(app: any, ctx: NeuralContext) {
  initNeural(ctx);
  const state = () => getNeuralState();
  const inScope = (req: any, r: any) =>
    req.instanceId === 'all'
      ? (!req.allowedInstances || req.allowedInstances.includes(r.instanceId || 'default'))
      : (r.instanceId || 'default') === (req.instanceId || 'default');
  const requireAdmin = (req: any, res: any) => {
    if (req.auth?.role !== 'admin') {
      res.status(403).json({ error: 'Forbidden: administrator role required' });
      return false;
    }
    return true;
  };

  app.get('/api/neural/status', (_req: any, res: any) => res.json(neuralStatus()));

  // Learned white-noise policy (Nova core): profiles from real
  // analyst dispositions, thresholds, eligibility + blocked reasons.
  app.get('/api/neural/white-noise', (_req: any, res: any) => res.json(whiteNoiseStatus()));

  app.get('/api/neural/models', (_req: any, res: any) => {
    const s = neuralStatus();
    res.json({ current: s.models, history: state().history });
  });

  // Training pipeline: bootstrap seed + analyst feedback + imported labeled
  // datasets (+ real telemetry for the anomaly baseline). Admin only.
  app.post('/api/neural/train', (req: any, res: any) => {
    if (!requireAdmin(req, res)) return;
    const bootstrap = ['auto', 'off', 'on'].includes(req.body?.bootstrap)
      ? req.body.bootstrap : undefined;
    const cards = trainAll({ bootstrap, force: req.body?.force === true });
    logAction('model.train.requested', { by: req.auth?.email || '', bootstrap: bootstrap || 'auto',
      force: req.body?.force === true });
    res.json({ trained: cards, status: neuralStatus() });
  });

  // Training-data inventory + harvest from real data paths (analyst/case
  // dispositions, agent detections/quarantine, known-good scans).
  app.get('/api/neural/datasets', (_req: any, res: any) => res.json(datasetSummary()));
  app.post('/api/neural/datasets/harvest', (req: any, res: any) => {
    if (!requireAdmin(req, res)) return;
    const result = harvestRealSamples();
    res.json({ ...result, dataset: datasetSummary(),
      note: 'Harvested samples join the next training run. POST /api/neural/train to retrain now.' });
  });

  // Model versioning: retained snapshots + rollback (admin).
  app.get('/api/neural/models/versions', (_req: any, res: any) => res.json(modelVersions()));
  app.post('/api/neural/models/:kind/rollback', (req: any, res: any) => {
    if (!requireAdmin(req, res)) return;
    const kind = req.params.kind;
    if (kind !== 'malware' && kind !== 'triage')
      return res.status(400).json({ error: 'kind must be malware or triage' });
    const card = rollbackModel(kind, req.body?.version || undefined);
    if (!card) return res.status(404).json({
      error: `No retained snapshot${req.body?.version ? ` ${req.body.version}` : ''} for ${kind}; ` +
        'snapshots are kept for the last 5 replaced versions.' });
    res.json({ rolledBackTo: card, versions: modelVersions() });
  });

  app.get('/api/neural/drift', (_req: any, res: any) => res.json(driftReport()));
  // Explicit drift check: records history; on drift raises a deduped
  // severity-7+ alert + escalation (drift must be acted on, not just shown).
  app.post('/api/neural/drift/check', async (req: any, res: any) => {
    res.json(await driftCheck(req.auth?.email || 'operator'));
  });
  app.get('/api/neural/drift/history', (_req: any, res: any) =>
    res.json({ history: state().driftHistory.slice(0, 100) }));
  // Probability + severity calibration: Platt reliability per model and
  // analyst-confirmed outcome rate per assigned severity 1-10.
  app.get('/api/neural/calibration', (_req: any, res: any) => res.json(severityCalibration()));
  // Gate-rejected challengers retained for inspection.
  app.get('/api/neural/models/challengers', (_req: any, res: any) => res.json({
    malware: state().challengers.malware.map((c: any) => c.card),
    triage: state().challengers.triage.map((c: any) => c.card),
    note: 'Challengers the champion/challenger gate rejected; the champion kept serving. ' +
      'POST /api/neural/train {force:true} (admin) overrides the gate and is audit-logged as forced.',
  }));
  // Plain-language explanation + counterfactual for one record or file.
  app.post('/api/neural/explain', (req: any, res: any) => {
    // Scoring mutates drift/counters only; persist coalesced
    // incrementally instead of write-through full-state (phase 16).
    ctx.scheduleNeuralSave?.();
    if (req.body?.kind === 'malware' || req.body?.contentBase64 || req.body?.content) {
      const buf = decodeFile(req.body || {});
      if (!buf) return res.status(400).json({ error: 'contentBase64 or content is required for file explanation' });
      const verdict = scoreFile(buf, String(req.body?.filename || ''));
      return res.json({ kind: 'malware', verdict: verdict.verdict,
        pMalicious: verdict.pMalicious, pMaliciousRaw: verdict.pMaliciousRaw,
        severity: verdict.severity, explanation: verdict.explanation,
        topFeatures: verdict.topFeatures, reasons: verdict.reasons });
    }
    const record = req.body?.record || req.body?.event || req.body || {};
    const decision = scoreEvent(record);
    res.json({ kind: 'triage', severity: decision.severity, action: decision.action,
      handledBy: decision.handledBy, pEscalate: decision.pEscalate,
      pEscalateRaw: decision.pEscalateRaw, calibration: decision.calibration,
      explanation: decision.explanation, topFeatures: decision.topFeatures,
      guardrails: decision.guardrails, reasons: decision.reasons,
      policy: 'severity 1-6 AI handles autonomously; 7+ escalates to Gustavo' });
  });
  app.get('/api/neural/evaluate', (_req: any, res: any) => res.json(evaluationProbes()));

  // Import a labeled dataset (e.g. a public corpus converted to feature
  // vectors, or labeled files/events). Samples: {kind, label, features[] |
  // contentBase64+filename | event}. Provenance is recorded per sample.
  app.post('/api/neural/datasets/import', (req: any, res: any) => {
    if (!requireAdmin(req, res)) return;
    const samples = Array.isArray(req.body?.samples) ? req.body.samples : null;
    if (!samples) return res.status(400).json({ error: 'samples[] is required' });
    const source = `imported-dataset:${String(req.body?.dataset || 'unnamed').slice(0, 80)}`;
    let imported = 0; const errors: string[] = [];
    for (const [i, s] of samples.entries()) {
      try {
        const kind = s.kind === 'malware' ? 'malware' : 'triage';
        const y = parseDispositionLabel(s.label);
        if (y === null) { errors.push(`sample ${i}: unrecognized label ${JSON.stringify(s.label)}`); continue; }
        let x: number[] | null = null;
        if (Array.isArray(s.features)) x = s.features.map(Number);
        else if (kind === 'malware') {
          const buf = decodeFile(s);
          if (buf) x = extractFileFeatures(buf, s.filename || '').vector;
        } else if (s.event || s.record) x = extractEventFeatures(s.event || s.record).vector;
        if (!x || x.some((v: number) => !Number.isFinite(v))) { errors.push(`sample ${i}: no usable features`); continue; }
        const ref = String(s.ref || crypto.createHash('sha256')
          .update(JSON.stringify(x)).digest('hex'));
        addFeedback(kind, x, y, source, ref, s.note || '',
          { deferRetrain: true, by: req.auth?.email || '' });
        imported++;
      } catch (e: any) { errors.push(`sample ${i}: ${e?.message || e}`); }
    }
    res.status(201).json({ imported, errors, source,
      note: 'Imported samples join the next training run (auto-retrain threshold applies). POST /api/neural/train to retrain now.' });
  });

  // --- Inference -----------------------------------------------------------
  app.post('/api/neural/score/event', (req: any, res: any) => {
    const decision = scoreEvent(req.body?.event || req.body || {});
    logAction('score.event', { severity: decision.severity, action: decision.action, by: req.auth?.email || req.auth?.apiKeyName || '' });
    ctx.scheduleNeuralSave?.();
    res.json(decision);
  });

  app.post('/api/neural/score/file', (req: any, res: any) => {
    const buf = decodeFile(req.body || {});
    if (!buf) return res.status(400).json({ error: `contentBase64 (max ${MAX_FILE_BYTES} bytes) or content is required` });
    const verdict = scoreFile(buf, String(req.body?.filename || ''));
    logAction('score.file', { sha256: verdict.sha256, verdict: verdict.verdict, severity: verdict.severity });
    ctx.scheduleNeuralSave?.();
    res.json(verdict);
  });

  app.post('/api/neural/score/batch', async (req: any, res: any) => {
    const items = Array.isArray(req.body?.items) ? req.body.items.slice(0, 500) : null;
    if (!items) return res.status(400).json({ error: 'items[] is required (max 500)' });
    let results: any[];
    try {
      results = await scoreQueue.submitBatch(items.map((item: any) => () => scoreEvent(item)));
    } catch (e: any) {
      if (e instanceof SharedPipelineFullError || e instanceof SharedPipelineTimeoutError) {
        res.setHeader('Retry-After', '2');
        return res.status(429).json({ error: e.message, queue: scoreQueue.metrics() });
      }
      throw e;
    }
    ctx.scheduleNeuralSave?.();
    res.json({ results });
  });

  // --- Uniform white-noise triage (alerts, tickets, any Nova app) ----------
  const triageOne = async (req: any, record: any) => {
    const decision = scoreEvent(record);
    const audit = logAction(`triage.${decision.action}`, {
      source: record.source || 'api', title: record.title || record.rule || record.subject || '',
      severity: decision.severity, reasons: decision.reasons,
      instanceId: req.instanceId || record.instanceId || 'default',
    });
    let escalation: any = null;
    if (decision.action === 'escalate') {
      escalation = await escalate(
        { ...record, id: record.id || audit.id, rule: record.rule || record.title || record.subject || 'Escalated item',
          instanceId: req.instanceId || record.instanceId || 'default' },
        decision, { sourceRecord: record });
    }
    return {
      ...decision, auditId: audit.id,
      disposition: decision.action === 'escalate'
        ? 'Escalated to Gustavo with full context (severity 7+ policy).'
        : decision.action === 'suppress'
          ? 'Suppressed as white noise by the AI; retained and searchable in the AI action log (never silently dropped).'
          : 'Auto-handled by the AI (severity 1-6 policy); logged for audit.',
      suggestedResolution: decision.action === 'escalate' ? null : [
        'AI reviewed the record and scored it below the escalation threshold.',
        'No human action required unless the pattern repeats or severity rises.',
        'Disagree? Submit analyst feedback (POST /api/neural/feedback) and the model retrains on it.',
      ],
      escalation,
    };
  };

  app.post('/api/neural/triage', async (req: any, res: any) => {
    const record = req.body?.record || req.body?.ticket || req.body?.event || req.body || {};
    const result = await triageOne(req, record);
    // Durable before responding (as under write-through), but only the
    // neural collections/KV are diffed -- not the whole state per
    // escalating alert (phase 16).
    await ctx.saveNeuralIncremental?.();
    res.json(result);
  });

  app.post('/api/neural/triage/batch', async (req: any, res: any) => {
    const items = Array.isArray(req.body?.items) ? req.body.items.slice(0, 500) : null;
    if (!items) return res.status(400).json({ error: 'items[] is required (max 500)' });
    // Shared BoundedPipeline (phase 30): bounded concurrency,
    // backpressure with honest 429, results in request order.
    let results: any[];
    try {
      results = await triageQueue.submitBatch(items.map((item: any) => () => triageOne(req, item)));
    } catch (e: any) {
      if (e instanceof SharedPipelineFullError || e instanceof SharedPipelineTimeoutError) {
        await ctx.saveNeuralIncremental?.();
        res.setHeader('Retry-After', '2');
        return res.status(429).json({ error: e.message, queue: triageQueue.metrics() });
      }
      throw e;
    }
    const summary = {
      total: results.length,
      suppressed: results.filter((r) => r.action === 'suppress').length,
      autoHandled: results.filter((r) => r.action === 'auto-handle').length,
      escalated: results.filter((r) => r.action === 'escalate').length,
    };
    // One incremental persist for the whole batch, however many items
    // escalated (phase 16).
    await ctx.saveNeuralIncremental?.();
    res.json({ summary, results });
  });

  // --- Analyst feedback loop -------------------------------------------------
  // Strict labels only: an unrecognized disposition is refused (400) and
  // records nothing, instead of silently training as negative. Repeats
  // of the same alert/file/record update one sample; a second analyst
  // disagreeing quarantines it from training until an admin resolves.
  app.post('/api/neural/feedback', (req: any, res: any) => {
    const { alertId, disposition, note, kind, label, filename } = req.body || {};
    const y = parseDispositionLabel(label !== undefined ? label : disposition);
    if (y === null)
      return res.status(400).json({ error: 'disposition must be true_positive or false_positive (or label 1/0); nothing was recorded' });
    const by = req.auth?.email || req.auth?.apiKeyName || '';
    const reply = (kindName: string, r: any) => res.status(201).json({
      recorded: r.sample.id, kind: kindName, label: r.sample.y,
      updated: !!r.updated, quarantined: !!r.quarantined,
      ...(r.quarantined ? { note: 'Conflicting analyst labels: sample quarantined from training until an admin resolves it.' } : {}),
      retrained: r.retrained?.map((c: any) => c.version) || null });
    if (alertId) {
      const alert = ctx.getAlerts().find((a) => a.id === alertId && inScope(req, a));
      if (!alert) return res.status(404).json({ error: 'Alert not found' });
      const r = feedbackForAlert(alert, String(label !== undefined ? label : disposition), note || '', by);
      if (!r) return res.status(400).json({ error: 'Unrecognized disposition; nothing was recorded' });
      if (!r.quarantined)
        alert.neuralFeedback = { disposition: disposition || label, by, at: new Date().toISOString() };
      return reply('triage', r);
    }
    if (kind === 'malware') {
      const buf = decodeFile(req.body || {});
      if (!buf) return res.status(400).json({ error: 'contentBase64 or content is required for file feedback' });
      const ref = crypto.createHash('sha256').update(buf).digest('hex');
      return reply('malware', addFeedback('malware',
        extractFileFeatures(buf, filename || '').vector, y,
        'analyst-feedback', ref, note || String(disposition || ''), { by }));
    }
    const record = req.body?.record || req.body?.event;
    if (!record) return res.status(400).json({ error: 'alertId, or kind=malware with file content, or record/event is required' });
    const ref = crypto.createHash('sha256')
      .update(JSON.stringify(record)).digest('hex');
    return reply('triage', addFeedback('triage',
      extractEventFeatures(record).vector, y, 'analyst-feedback', ref,
      note || String(disposition || ''), { by }));
  });
  app.get('/api/neural/feedback', (req: any, res: any) => {
    res.json(listFeedback({
      kind: ['malware', 'triage'].includes(String(req.query.kind)) ? String(req.query.kind) : undefined,
      quarantined: req.query.quarantined === undefined ? undefined
        : String(req.query.quarantined) === '1',
      limit: Number(req.query.limit) || undefined,
    }));
  });
  app.post('/api/neural/feedback/:id/resolve', (req: any, res: any) => {
    if (!requireAdmin(req, res)) return;
    const y = parseDispositionLabel(req.body?.label !== undefined ? req.body.label : req.body?.disposition);
    if (y === null) return res.status(400).json({ error: 'label 1/0 or disposition true_positive|false_positive is required' });
    const s = resolveFeedbackConflict(String(req.params.id), y, req.auth?.email || '');
    if (!s) return res.status(404).json({ error: 'Feedback sample not found' });
    const { x: _x, ...view } = s as any;
    res.json({ resolved: view });
  });
  app.delete('/api/neural/feedback/:id', (req: any, res: any) => {
    if (!requireAdmin(req, res)) return;
    const removed = retractFeedback(String(req.params.id), req.auth?.email || '');
    if (!removed) return res.status(404).json({ error: 'Feedback sample not found' });
    res.json({ success: true, retracted: removed.id, kind: removed.kind });
  });

  // --- Auditability: every AI action, suppressed items searchable -----------
  app.get('/api/neural/actions', (req: any, res: any) => {
    const q = String(req.query.q || '').slice(0, 500).toLowerCase();
    const action = String(req.query.action || '');
    let list = state().actions.filter((a) => inScope(req, a));
    if (action) list = list.filter((a) => a.action === action || a.action.startsWith(action));
    if (q) list = list.filter((a) => JSON.stringify(a).toLowerCase().includes(q));
    res.json({ total: list.length, actions: list.slice(0, clampLimit(req.query.limit, 200, 1000)) });
  });

  app.get('/api/neural/suppressed', (req: any, res: any) => {
    const q = String(req.query.q || '').slice(0, 500).toLowerCase();
    let list = ctx.getAlerts().filter((a) => a.status === 'AI-Suppressed' && inScope(req, a));
    if (q) list = list.filter((a) => JSON.stringify(a).toLowerCase().includes(q));
    res.json({ total: list.length, suppressed: list,
      note: 'Suppressed alerts are retained in full and searchable; nothing is silently dropped.' });
  });

  app.get('/api/neural/escalations', (req: any, res: any) => {
    res.json(state().escalations.filter((e) => inScope(req, e)));
  });

  // --- Behavioral anomaly detection ------------------------------------------
  app.post('/api/neural/anomaly/scan', (req: any, res: any) => {
    res.json(anomalyScan(Number(req.body?.threshold) || 0.65));
  });
  app.get('/api/neural/anomalies', (_req: any, res: any) => res.json(anomalyScan()));

  // --- Compliance remediation suggestions --------------------------------------
  app.post('/api/neural/compliance/suggest', async (req: any, res: any) => {
    const checkDef = req.body?.checkId ? CHECK_BY_ID.get(req.body.checkId) : undefined;
    if (req.body?.checkId && !checkDef)
      return res.status(404).json({ error: `Unknown compliance check "${req.body.checkId}"` });
    const suggestion: any = complianceSuggestion(req.body || {}, checkDef);
    if (req.body?.enrich === true) suggestion.gemini = await geminiEnrich(ctx,
      `Compliance gap: ${suggestion.title} (status ${suggestion.status}). ` +
      `Local suggestion steps: ${suggestion.steps.map((s: any) => s.step).join(' ')} ` +
      'Add concise, concrete remediation detail. Do not claim any action was taken.');
    res.json(suggestion);
  });

  // --- Optional Gemini enrichment (labelled; engine works without it) --------
  app.post('/api/neural/enrich', async (req: any, res: any) => {
    let record = req.body?.record || req.body?.event || null;
    if (req.body?.alertId) {
      record = ctx.getAlerts().find((a) => a.id === req.body.alertId && inScope(req, a));
      if (!record) return res.status(404).json({ error: 'Alert not found' });
    }
    if (!record && !req.body?.text)
      return res.status(400).json({ error: 'alertId, record/event, or text is required' });
    const local = record ? scoreEvent(record) : null;
    const gemini = await geminiEnrich(ctx,
      `Security record: ${JSON.stringify(record || req.body.text).slice(0, 4000)}\n` +
      (local ? `Local neural engine severity ${local.severity}/10, action ${local.action}, reasons: ${local.reasons.join('; ')}.\n` : '') +
      'Summarize what this is, likely impact, and next steps. Do not invent facts not in the record.');
    res.json({
      source: 'neural-engine (local model)',
      local, gemini,
      note: gemini.configured
        ? 'Gemini text is optional enrichment, labelled as such; the severity/action decision is the local model\'s.'
        : 'Gemini is not configured (no GEMINI_API_KEY); local model result only. The engine works fully without it.',
    });
  });
}

async function geminiEnrich(ctx: NeuralContext, prompt: string) {
  const ai = ctx.getAiClient();
  if (!ai) return { configured: false, source: 'none', text: null,
    error: 'GEMINI_API_KEY is not set; no Gemini enrichment was generated.' };
  try {
    const response = await ai.models.generateContent({ model: 'gemini-2.5-flash', contents: prompt });
    if (!response.text) return { configured: true, source: 'gemini (optional enrichment)', text: null, error: 'Gemini returned an empty response.' };
    return { configured: true, source: 'gemini (optional enrichment)', text: response.text };
  } catch (e: any) {
    return { configured: true, source: 'gemini (optional enrichment)', text: null,
      error: `Gemini call failed (${e?.message || e}); local model result stands.` };
  }
}

export { trainAnomaly };
