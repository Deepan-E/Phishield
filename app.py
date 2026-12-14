from flask import Flask, request, jsonify, render_template, redirect, url_for, flash, send_file
from flask_wtf.csrf import CSRFProtect, CSRFError
from mysql.connector import Error

from config import SECRET_KEY
from services import gmail_service, monitor_service as monitor
from services import notification_service as notifications
from services import mailbox_overview as mailbox_stats
from services.recommendation_service import recommendations
from services.risk_engine import analyze_email
from services.correlation_indicators import normalize_domain
from services.campaign_service import list_campaigns, get_campaign_members
from services.graph_service import graph_overview
from services.evaluation_service import read_cases, evaluate
from services.dashboard_service import get_dashboard
from services.report_generator import generate_report
from services.investigation_service import (
    save_investigation, list_investigations, get_investigation,
    update_investigation, RISK_LEVELS, STATUSES
)

app = Flask(__name__)
if not SECRET_KEY:
    raise RuntimeError('SECRET_KEY is missing from .env')
app.config.update(
    SECRET_KEY=SECRET_KEY,
    MAX_CONTENT_LENGTH=3 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    TRUSTED_HOSTS=['127.0.0.1', 'localhost']
)
csrf = CSRFProtect(app)
MAX_TEXT_LENGTH = 16000
MAX_FILE_SIZE = 2 * 1024 * 1024


def error_response(message, status=400):
    if request.is_json:
        return jsonify(error=message), status
    return render_template('error.html', message=message, status=status), status


def database_error():
    app.logger.error('Database operation failed')
    return error_response('Unable to complete database operation. Please retry.', 500)


@app.route('/')
def home():
    return render_template('index.html')


@app.route('/analyze', methods=['POST'])
def analyze():
    def invalid(message):
        if request.is_json:
            return jsonify(error=message), 400
        return render_template('index.html', error=message), 400

    if request.is_json:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return invalid('Valid JSON input is required')
        raw_email = data.get('email', '')
        if not isinstance(raw_email, str):
            return invalid('Email must be text')
    else:
        raw_email = request.form.get('email', '')
        uploaded_file = request.files.get('email_file')
        if uploaded_file and uploaded_file.filename:
            if raw_email.strip():
                return invalid('Use either pasted text or a file, not both')
            if not uploaded_file.filename.lower().endswith('.eml'):
                return invalid('Only .eml files are allowed')
            raw_email = uploaded_file.read(MAX_FILE_SIZE + 1)
            if len(raw_email) > MAX_FILE_SIZE:
                return invalid('Email file exceeds the 2 MiB limit')
    if not raw_email.strip():
        return invalid('Email content is required')
    if isinstance(raw_email, str) and len(raw_email) > MAX_TEXT_LENGTH:
        return invalid('Email exceeds 16000 characters')
    try:
        online = (data.get('online') is True if request.is_json
                  else request.form.get('online') == 'yes')
        result = analyze_email(raw_email, online=online)
    except (ValueError, LookupError, TypeError, RecursionError):
        return invalid('Unable to process the submitted email')
    try:
        investigation_id = save_investigation(result)
    except Error:
        return database_error()
    notifications.notify_investigation(result, investigation_id, 'manual')
    result.pop('correlation', None)  # Internal fingerprint and indicators stay local.
    result['investigation_id'] = investigation_id
    if request.is_json:
        return jsonify(result), 201
    return redirect(url_for('investigation_detail', investigation_id=investigation_id), code=303)


def mailbox_page(error=None, status=200):
    state = monitor.snapshot()
    connected = gmail_service.connected()
    period = request.args.get('period', 'all')
    if period not in mailbox_stats.PERIODS:
        period = 'all'
    overview, overview_error = None, None
    try:
        if connected and state.get('account'):
            overview = mailbox_stats.overview(state['account'], period)
    except Error:
        app.logger.warning('Mailbox overview database query failed')
        overview_error = 'Historical statistics unavailable. Check the database and refresh.'
    return render_template('mailbox.html', connected=connected, monitor=state, error=error,
                           overview=overview, overview_error=overview_error,
                           period=period, periods=mailbox_stats.PERIODS), status


@app.route('/settings', methods=['GET', 'POST'])
def settings():
    error = None
    status = 200
    if request.method == 'POST':
        action = request.form.get('action')
        try:
            if action == 'save':
                values = {key: key in request.form for key in notifications.DEFAULTS}
                if any(request.form.getlist(key) not in ([], ['yes']) for key in values):
                    return error_response('Invalid notification preferences', 400)
                notifications.save_settings(values)
                flash('Notification and response preferences saved.')
            elif action == 'test':
                notifications.send_test()
                flash('Test notification submitted to Windows. Check the notification center.')
            else:
                return error_response('Unknown settings operation', 400)
            return redirect(url_for('settings'), code=303)
        except notifications.NotificationError as exc:
            error, status = str(exc), 400
    try:
        values = notifications.load_settings()
    except notifications.NotificationError as exc:
        values = dict(notifications.DEFAULTS, desktop_enabled=False)
        error = error or str(exc)
    return render_template('settings.html', values=values,
                           fields=notifications.SETTING_FIELDS,
                           error=error), status


@app.route('/mailbox')
def mailbox():
    return mailbox_page()


@app.route('/mailbox/scan', methods=['POST'])
def mailbox_scan():
    try:
        stats = monitor.manual_scan()
    except gmail_service.MailboxError as exc:
        return mailbox_page(str(exc), 400)
    except Error:
        return database_error()
    flash('Scan complete: {imported} imported, {duplicates} already imported, '
          '{skipped} skipped, {high} high risk.'.format(**stats))
    return redirect(url_for('mailbox'), code=303)


@app.route('/mailbox/action/<action>', methods=['POST'])
def mailbox_action(action):
    operations = {'connect': monitor.connect, 'verify': monitor.verify_account,
                  'start': monitor.start, 'pause': monitor.pause,
                  'reset': lambda: monitor.manual_scan(reset=True)}
    if action not in operations:
        return error_response('Unknown mailbox operation', 404)
    if action == 'reset' and request.form.get('confirm_reset') != 'yes':
        return mailbox_page('Confirm the limited new sync baseline first.', 400)
    try:
        operations[action]()
    except gmail_service.MailboxError as exc:
        return mailbox_page(str(exc), 400)
    except Error:
        return database_error()
    return redirect(url_for('mailbox'), code=303)


@app.route('/mailbox/disconnect', methods=['POST'])
def mailbox_disconnect():
    try:
        monitor.disconnect()
    except gmail_service.MailboxError as exc:
        return mailbox_page(str(exc), 400)
    except OSError:
        return error_response('Unable to remove local authorization.', 500)
    flash('Local authorization removed. Revoke PHISHIELD in your Google Account to end access completely.')
    return redirect(url_for('mailbox'), code=303)


@app.route('/assurance', methods=['GET', 'POST'])
def assurance():
    data = None
    error = None
    status = 200
    if request.method == 'POST':
        action = request.form.get('action')
        if action not in ('check', 'recover'):
            return error_response('Invalid assurance operation', 400)
        try:
            data = monitor.assurance_check(recover=action == 'recover')
        except gmail_service.MailboxError as exc:
            error, status = str(exc), 400
        except Error:
            return database_error()
    return render_template('assurance.html', data=data, error=error,
                           connected=gmail_service.connected(), monitor=monitor.snapshot()), status


@app.route('/campaigns')
def campaigns():
    try:
        rows = list_campaigns()
    except Error:
        return database_error()
    return render_template('campaigns.html', rows=rows)


@app.route('/campaigns/members')
def campaign_members():
    origin = request.args.get('origin', '')
    link = request.args.get('link', '')
    if (not origin or not link or origin == link or len(origin) > 253 or len(link) > 253
            or normalize_domain(origin) != origin or normalize_domain(link) != link):
        return error_response('Invalid campaign indicators')
    try:
        rows, truncated = get_campaign_members(origin, link)
    except Error:
        return database_error()
    return render_template('campaign_members.html', rows=rows, origin=origin,
                           link=link, truncated=truncated)


@app.route('/campaigns/graph')
def campaign_graph():
    group = request.args.get('group')
    try:
        group = int(group) if group is not None else None
    except ValueError:
        return error_response('Invalid group identifier')
    if group is not None and not 1 <= group <= 2147483647:
        return error_response('Invalid group identifier')
    try:
        data = graph_overview(group)
    except Error:
        return database_error()
    if group is not None and data['selected'] is None:
        return error_response('Campaign group no longer available. Open Threat campaigns to refresh.', 404)
    return render_template('campaign_graph.html', data=data)


@app.route('/evaluation', methods=['GET', 'POST'])
def evaluation():
    data = None
    if request.method == 'POST':
        try:
            data = evaluate(read_cases())
        except (OSError, ValueError, LookupError, TypeError, RecursionError):
            return error_response('Unable to evaluate the bundled synthetic cases.', 500)
    return render_template('evaluation.html', data=data)


@app.route('/dashboard')
def dashboard():
    try:
        data = get_dashboard()
    except Error:
        return database_error()
    return render_template('dashboard.html', data=data)


@app.route('/investigations/<int:investigation_id>/report')
def investigation_report(investigation_id):
    try:
        record = get_investigation(investigation_id)
    except Error:
        return database_error()
    if record is None:
        return error_response('Investigation not found', 404)
    return send_file(generate_report(record), mimetype='application/pdf',
                     as_attachment=True, download_name=f'PHISHIELD-investigation-{investigation_id}.pdf')


@app.route('/investigations')
def history():
    search = request.args.get('q', '').strip()
    risk = request.args.get('risk', '')
    status = request.args.get('status', '')
    try:
        page = int(request.args.get('page', '1'))
    except ValueError:
        return error_response('Invalid page number')
    if (len(search) > 200 or risk not in ('', *RISK_LEVELS)
            or status not in ('', *STATUSES) or not 1 <= page <= 10000):
        return error_response('Invalid search or filter')
    try:
        rows, has_next = list_investigations(search, risk, status, page)
    except Error:
        return database_error()
    return render_template('history.html', rows=rows, has_next=has_next,
                           page=page, q=search, risk=risk, status=status,
                           risks=RISK_LEVELS, statuses=STATUSES)


@app.route('/investigations/<int:investigation_id>')
def investigation_detail(investigation_id):
    try:
        record = get_investigation(investigation_id)
    except Error:
        return database_error()
    if record is None:
        return error_response('Investigation not found', 404)
    history = record.get('response_history', [])
    live = None
    if history:
        try:
            live = monitor.message_status(investigation_id)
        except gmail_service.MailboxError as exc:
            live = dict(state='Status unavailable', tone='medium', action=None, message=str(exc))
        except Error:
            live = dict(state='Status unavailable', tone='medium', action=None,
                        message='Unable to retrieve the Gmail response record. Refresh and retry.')
    state = monitor.snapshot()
    return render_template('detail.html', record=record, statuses=STATUSES,
                           recommendations=recommendations(record), response_history=history,
                           response_status=live, response_paused=not (state['active'] or state['busy']))


@app.route('/investigations/<int:investigation_id>/response', methods=['POST'])
def investigation_response(investigation_id):
    action = request.form.get('action')
    if action not in ('archive', 'restore') or request.form.get('confirm') != 'yes':
        return error_response('Confirm the requested Gmail response first.', 400)
    try:
        outcome = monitor.message_response(investigation_id, action)
    except gmail_service.MailboxError as exc:
        flash(str(exc), 'error')
    except Error:
        return database_error()
    else:
        flash({'succeeded': 'Gmail confirmed the requested Inbox label change.',
               'skipped': 'No label change made: message was not eligible.',
               'failed': 'Gmail response was not confirmed. Review the message and retry if appropriate.'}[outcome],
              'message' if outcome == 'succeeded' else 'error')
    return redirect(url_for('investigation_detail', investigation_id=investigation_id), code=303)


@app.route('/investigations/<int:investigation_id>/review', methods=['POST'])
def review_investigation(investigation_id):
    status = request.form.get('status', '')
    notes = request.form.get('notes', '').strip()
    if status not in STATUSES or len(notes) > 2000:
        return error_response('Choose a valid status and keep notes within 2000 characters')
    try:
        updated = update_investigation(investigation_id, status, notes)
    except Error:
        return database_error()
    if not updated:
        return error_response('Investigation not found', 404)
    flash('Investigation review saved.')
    return redirect(url_for('investigation_detail', investigation_id=investigation_id), code=303)


@app.errorhandler(CSRFError)
def csrf_error(error):
    return error_response('Invalid or expired security token. Refresh the page.', 400)


@app.errorhandler(413)
def request_too_large(error):
    return error_response('Request exceeds the size limit', 413)


@app.after_request
def security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Cache-Control'] = 'no-store'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; object-src 'none'; frame-ancestors 'none'; "
        "base-uri 'self'; form-action 'self'"
    )
    return response


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=False)
