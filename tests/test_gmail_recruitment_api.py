import unittest
from unittest.mock import patch
from flask import Flask

import gmail_recruitment_api as gmail


class GmailRecruitmentClassificationTests(unittest.TestCase):
    def test_automated_senders_and_ats_are_not_replyable(self):
        self.assertTrue(gmail._automated("KAPPA <no-reply@example.com>", {}))
        self.assertTrue(gmail._automated("Hiring <jobs@greenhouse.io>", {}))
        self.assertTrue(gmail._automated("Recruiting <hr@example.com>", {"auto-submitted": "auto-generated"}))
        self.assertFalse(gmail._automated("Ana Recruiter <ana@company.com>", {"auto-submitted": "no"}))

    def test_interview_event_extracts_date_and_time(self):
        event = gmail._event("Sua entrevista será em 28/12/2026 às 14:30")
        self.assertEqual(event["date"], "28/12/2026")
        self.assertEqual(event["time"], "14:30")
        self.assertFalse(event["needs_confirmation"])

    def test_interview_without_time_requires_confirmation(self):
        event = gmail._event("Vamos marcar uma entrevista em breve")
        self.assertTrue(event["needs_confirmation"])

    def test_reply_sanitizer_removes_cpf_and_phone(self):
        result = gmail._sanitize_reply("Confirmo meu CPF 123.456.789-09 e telefone (21) 99999-1234.")
        self.assertNotIn("123.456.789-09", result)
        self.assertNotIn("99999-1234", result)


class GmailRecruitmentDraftRouteTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.app.register_blueprint(gmail.create_gmail_recruitment_blueprint(lambda: None))
        self.client = self.app.test_client()

    @patch.object(gmail, "_google")
    @patch.object(gmail, "_access_token", return_value="opaque-token")
    @patch.object(gmail, "_connection", return_value=("connection", "user@example.com", b"a", b"b", None))
    @patch.object(gmail, "_auth", return_value=("raw", "digest", "tenant", None))
    def test_create_reply_draft_creates_draft_without_sending(self, auth, connection, access, google):
        google.side_effect = [
            {"id": "message-1", "threadId": "thread-1", "payload": {"headers": [
                {"name": "From", "value": "Ana Recruiter <ana@company.com>"},
                {"name": "Subject", "value": "Entrevista"},
                {"name": "Message-ID", "value": "<msg-1>"},
            ]}},
            {"id": "draft-1", "message": {"threadId": "thread-1"}},
        ]
        response = self.client.post("/api/v1/gmail/create-reply-draft",
            json={"message_id": "message-1", "reply_text": "Olá, confirmo minha disponibilidade."})
        self.assertEqual(response.status_code, 201)
        self.assertFalse(response.json["sent"])
        self.assertTrue(response.json["requires_manual_review"])
        self.assertEqual(google.call_args_list[1].args[1].endswith("/drafts"), True)

    @patch.object(gmail, "_google")
    @patch.object(gmail, "_access_token", return_value="opaque-token")
    @patch.object(gmail, "_connection", return_value=("connection", "noreply@example.com", b"a", b"b", None))
    @patch.object(gmail, "_auth", return_value=("raw", "digest", "tenant", None))
    def test_automated_sender_cannot_receive_reply_draft(self, auth, connection, access, google):
        google.return_value = {"id": "message-1", "threadId": "thread-1", "payload": {"headers": [
            {"name": "From", "value": "No Reply <noreply@example.com>"},
            {"name": "Subject", "value": "Atualização"},
        ]}}
        response = self.client.post("/api/v1/gmail/create-reply-draft",
            json={"message_id": "message-1", "reply_text": "Obrigado."})
        self.assertEqual(response.status_code, 409)
        self.assertEqual(google.call_count, 1)


if __name__ == "__main__":
    unittest.main()
