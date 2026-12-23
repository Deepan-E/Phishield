"""Check the selected app database without modifying it."""
from pathlib import Path
import re
from db import fetch_all
from mysql.connector import Error

QUERY = """SELECT TABLE_NAME AS tbl, COLUMN_NAME AS col, COLUMN_TYPE AS typ,
COLUMN_KEY AS idx, IS_NULLABLE AS nullable, COLUMN_DEFAULT AS defval, EXTRA AS extra
FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE()"""


def expected():
    sql = Path(__file__).with_name('schema.sql').read_text(encoding='utf8')
    for table, body in re.findall(r'CREATE TABLE IF NOT EXISTS (\w+) \((.*?)\) ENGINE=', sql, re.S):
        columns = re.findall(r'^    ([a-z]\w*)\s+[A-Z]', body, re.M)
        if not columns:
            raise ValueError('No columns for ' + table)
        yield table, set(columns)


def problems(rows):
    columns = {(r['tbl'], r['col']): r for r in rows}
    issues = []
    for table, required in expected():
        for name in sorted(required):
            r = columns.get((table, name))
            if not r:
                issues.append('Missing or inaccessible: ' + table + '.' + name)
                continue
            if table == 'mailbox_accounts' and name == 'provider' and r['typ'].startswith('enum('):
                if not {'gmail','outlook','yahoo'} <= set(re.findall("'([^']+)'", r['typ'])):
                    issues.append('Unsupported mailbox provider values')
            if table == 'mailbox_imports' and name == 'gmail_key' and r['nullable'] != 'YES':
                issues.append('gmail_key must allow NULL for other providers')
            if table == 'mailbox_accounts' and name == 'id' and 'auto_increment' not in r['extra']:
                issues.append('Mailbox ID must be auto-generated')
            if (table,name) in {('mailbox_accounts','checkpoint'),('mailbox_accounts','created_at'),
                                ('mailbox_imports','imported_at')} and r['nullable']=='NO' and r['defval'] is None:
                issues.append('Missing default for '+table+'.'+name)
        if table == 'mailbox_imports':
            keys = {c for (t,c),r in columns.items() if t == table and r['idx']=='PRI'}
            if keys != {'mailbox_id','message_key'}:
                issues.append('Unexpected mailbox import primary key')
    return issues


def main():
    try:
        issues = problems(fetch_all(QUERY))
    except Error as error:
        print('Cannot inspect MySQL. Check the service and .env. Error code:', error.errno)
        return 1
    for issue in issues:
        print(issue)
    if not issues:
        print('Required columns and mailbox checks passed. No database changes.')
    return int(bool(issues))


if __name__ == '__main__':
    raise SystemExit(main())
