from db import transaction


def save_investigation(result):

    with transaction() as cursor:

        query = """
            INSERT INTO investigations
            (sender, subject, risk_score, risk_level)
            VALUES (%s, %s, %s, %s)
        """

        params = (
            result["sender"],
            result["subject"],
            result["risk_score"],
            result["risk_level"]
        )

        cursor.execute(query, params)

        investigation_id = cursor.lastrowid

        finding_query = """
            INSERT INTO findings
            (investigation_id, category, reason, weight)
            VALUES (%s, %s, %s, %s)
        """

        finding_params = [
            (
                investigation_id,
                finding["category"],
                finding["reason"],
                finding["weight"]
            )
            for finding in result["findings"]
        ]

        if finding_params:
            cursor.executemany(
                finding_query,
                finding_params
            )

    return investigation_id