from django.test import TestCase
from django.urls import reverse
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_encode

from .models import Country, LegalEntity, User
from .tokens import invitation_token_generator


class CustomerSignupTests(TestCase):
    """Tests for invited customer registration and access requests."""

    def setUp(self):
        self.entity = LegalEntity.objects.create(
            code="CANNA_CA",
            name="CANNA Canada Corp.",
        )
        self.country = Country.objects.create(
            code="CA",
            name="Canada",
            legal_entity=self.entity,
        )
        self.other_country = Country.objects.create(
            code="DE",
            name="Germany",
            legal_entity=self.entity,
        )
        self.invited_user = User(
            email="grower@northstarlp.ca",
            status=User.Status.PENDING_APPROVAL,
            is_active=True,
        )
        self.invited_user.set_unusable_password()
        self.invited_user.save()

        self.uidb64 = urlsafe_base64_encode(force_bytes(self.invited_user.pk))
        self.token = invitation_token_generator.make_token(self.invited_user)
        self.invite_url = reverse(
            "accept_invite",
            kwargs={"uidb64": self.uidb64, "token": self.token},
        )

    def test_invited_customer_renders_registration_page(self):
        response = self.client.get(self.invite_url)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Licensed Producer Registration")
        self.assertContains(response, self.invited_user.email)
        self.assertContains(response, "Submit LP Registration")

    def test_invited_customer_registration_updates_user_and_syncs_entity(self):
        response = self.client.post(
            self.invite_url,
            {
                "first_name": "Claire",
                "last_name": "Bouchard",
                "email": self.invited_user.email,
                "phone": "+1 416 555 0100",
                "country": self.country.pk,
                "password": "StrongPassword123!",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Registration submitted and awaiting approval.")

        self.invited_user.refresh_from_db()
        self.assertEqual(self.invited_user.first_name, "Claire")
        self.assertEqual(self.invited_user.last_name, "Bouchard")
        self.assertEqual(self.invited_user.phone, "+1 416 555 0100")
        self.assertTrue(self.invited_user.check_password("StrongPassword123!"))
        self.assertEqual(self.invited_user.status, User.Status.PENDING_APPROVAL)
        self.assertEqual(
            list(self.invited_user.countries.values_list("code", flat=True)),
            ["CA"],
        )
        self.assertEqual(
            list(self.invited_user.legal_entities.values_list("code", flat=True)),
            ["CANNA_CA"],
        )

        # Invite link becomes invalid once completed
        revisit = self.client.get(self.invite_url)
        self.assertEqual(revisit.status_code, 200)
        self.assertContains(revisit, "Invitation link is invalid or has already been used.")

    def test_invited_customer_cannot_change_email_to_different_address(self):
        response = self.client.post(
            self.invite_url,
            {
                "first_name": "Claire",
                "last_name": "Bouchard",
                "email": "attacker@other.com",
                "phone": "+1 416 555 0100",
                "country": self.country.pk,
                "password": "StrongPassword123!",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Please enter the invited email address")
        self.invited_user.refresh_from_db()
        self.assertFalse(self.invited_user.has_usable_password())

    def test_invalid_invite_token_shows_error(self):
        bad_url = reverse(
            "accept_invite",
            kwargs={"uidb64": self.uidb64, "token": "invalid-token"},
        )
        response = self.client.get(bad_url)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Invitation link is invalid or has already been used.")

    def test_signup_with_uid_and_token_query_params_onboards_invited_user(self):
        url = f"{reverse('signup')}?uid={self.uidb64}&token={self.token}"
        response = self.client.post(
            url,
            {
                "first_name": "Marcus",
                "last_name": "Lindqvist",
                "email": self.invited_user.email,
                "phone": "+49 30 123456",
                "country": self.other_country.pk,
                "password": "StrongPassword123!",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Registration submitted and awaiting approval.")
        self.invited_user.refresh_from_db()
        self.assertEqual(
            list(self.invited_user.countries.values_list("code", flat=True)),
            ["DE"],
        )

    def test_direct_signup_cannot_claim_existing_invited_email(self):
        response = self.client.post(
            reverse("signup"),
            {
                "first_name": "Fake",
                "last_name": "User",
                "email": self.invited_user.email,
                "phone": "+1 416 555 0199",
                "country": self.country.pk,
                "password": "StrongPassword123!",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "An account with this email address already exists.")
        self.invited_user.refresh_from_db()
        self.assertFalse(self.invited_user.has_usable_password())
