from services.risk_engine import analyze_email


def test_phishing_email():
    email = """From: support@example.com
Reply-To: attacker@example.org
Subject: Urgent - Account suspended
Authentication-Results: mx.example.com; spf=fail

Verify your account.
Confirm your password.
http://192.0.2.10/login
"""

    result = analyze_email(email)

    assert result["risk_level"] == "High"
    assert result["risk_score"] == 100
    assert len(result["findings"]) > 0


def test_normal_email():
    email = """From: colleague@example.com
Subject: Team meeting

Our meeting is scheduled for Monday.
"""

    result = analyze_email(email)

    assert result["risk_level"] == "Low"
    assert result["risk_score"] == 0


def test_medium_risk_email():
    email = """From: support@example.com
Reply-To: contact@example.org
Subject: Urgent

Please contact our support team.
"""

    result = analyze_email(email)

    assert result["risk_level"] == "Medium"
    assert result["risk_score"] == 30