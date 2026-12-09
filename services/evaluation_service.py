"""Offline rule-engine evaluation using explicit, independently supplied labels."""
import csv
from pathlib import Path

THRESHOLD = 30  # Medium/High = flagged for review; fixed before evaluating.
MAX_CASES = 500
MAX_BYTES = 2 * 1024 * 1024
DATASET = Path(__file__).resolve().parent.parent / 'evaluation' / 'synthetic_cases.csv'
LABELS = {'phishing', 'legitimate'}


def read_cases(path=DATASET):
    with Path(path).open(encoding='utf-8-sig', newline='') as f:
        reader = csv.DictReader(f)
        if not {'id','label','scenario','email'}.issubset(reader.fieldnames or []):
            raise ValueError('CSV needs id, label, scenario and email columns')
        cases, seen_ids, seen_emails = [], set(), set()
        for row in reader:
            if len(cases) >= MAX_CASES:
                raise ValueError('Dataset exceeds case limit')
            if not all(isinstance(row.get(key), str) and row[key].strip() for key in ('id','label','scenario','email')):
                raise ValueError('Missing case field')
            raw = row['email'].replace('\r\n','\n').replace('\r','\n').strip()
            if (row['label'] not in LABELS or row['id'] in seen_ids or raw in seen_emails
                    or len(raw.encode('utf-8')) > MAX_BYTES):
                raise ValueError('Invalid label, duplicate case or oversized email')
            seen_ids.add(row['id']); seen_emails.add(raw)
            cases.append(dict(row, email=raw))
    if {row['label'] for row in cases} != LABELS:
        raise ValueError('Dataset must contain both classes')
    return cases


def evaluate(cases, analyzer=None):
    if analyzer is None:
        from services.risk_engine import analyze_email
        analyzer = analyze_email
    counts = dict(tp=0, tn=0, fp=0, fn=0)
    results = []
    for case in cases:
        result = analyzer(case['email'], online=False)
        score = result['risk_score']
        if not isinstance(score, int) or not 0 <= score <= 100:
            raise ValueError('Invalid engine score')
        flagged = score >= THRESHOLD
        actual = case['label'] == 'phishing'
        key = ('tp' if flagged else 'fn') if actual else ('fp' if flagged else 'tn')
        counts[key] += 1
        results.append({'id':case['id'], 'scenario':case['scenario'], 'label':case['label'],
                        'score':score, 'prediction':'Flagged' if flagged else 'Not flagged', 'outcome':key})
    tp, tn, fp, fn = (counts[k] for k in ('tp','tn','fp','fn'))
    def pct(n,d): return round(100*n/d, 1) if d else None
    return dict(counts=counts, total=len(results), threshold=THRESHOLD, results=results,
                metrics={'Accuracy':pct(tp+tn,len(results)), 'Precision':pct(tp,tp+fp),
                         'Recall':pct(tp,tp+fn), 'F1-score':pct(2*tp,2*tp+fp+fn),
                         'False-positive rate':pct(fp,fp+tn)},
                errors=[r for r in results if r['outcome'] in ('fp','fn')])
