import io
import tempfile
import zipfile

from django.contrib.auth.models import Group, Permission
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.test import TestCase, override_settings
from django.urls import reverse
from django.utils.encoding import force_bytes
from django.utils.http import urlsafe_base64_encode

from .models import (
    Batch,
    Country,
    Document,
    DocumentType,
    LegalEntity,
    Product,
    ProductCategory,
    ProductPackaging,
    User,
)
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


class CustomerPortalViewsTests(TestCase):
    """Tests for approved LP customer views: Dashboard, Products, Documents, Batches, Profile."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.media_override = override_settings(MEDIA_ROOT=self.temp_dir.name)
        self.media_override.enable()
        self.addCleanup(self.media_override.disable)

        self.entity_ca = LegalEntity.objects.create(code="CANNA_CA", name="CANNA Canada Corp.")
        self.entity_de = LegalEntity.objects.create(code="CANNA_DE", name="CANNA Deutschland GmbH")

        self.country_ca = Country.objects.create(code="CA", name="Canada", legal_entity=self.entity_ca)
        self.country_de = Country.objects.create(code="DE", name="Germany", legal_entity=self.entity_de)

        self.cat_base = ProductCategory.objects.create(code="BASE", name="Base Nutrients")
        self.cat_base.legal_entities.add(self.entity_ca, self.entity_de)

        self.pkg_1l = ProductPackaging.objects.create(code="1L", name="1 L Bottle")
        self.pkg_1l.legal_entities.add(self.entity_ca)

        self.prod_ca = Product.objects.create(
            category=self.cat_base,
            product_code="CN-TV-001",
            name="Terra Vega",
            short_description="Vegetative nutrient",
            usage_instructions="Mix 50 ml per 10 L water.",
            is_active=True,
        )
        self.prod_ca.legal_entities.add(self.entity_ca)
        self.prod_ca.packaging.add(self.pkg_1l)

        self.prod_de = Product.objects.create(
            category=self.cat_base,
            product_code="CN-DE-999",
            name="Germany Exclusive",
            is_active=True,
        )
        self.prod_de.legal_entities.add(self.entity_de)

        self.dt_sds = DocumentType.objects.create(
            code="SDS", name="Safety Data Sheet", has_country=True, has_product=True
        )
        self.dt_doc = DocumentType.objects.create(
            code="DOC", name="Declaration of Conformity", has_country=True, has_packaging=True
        )
        self.dt_qcc = DocumentType.objects.create(
            code="QCC", name="Quality Control Certificate", has_batch_no=True, has_product=True
        )

        self.doc_ca_pub = Document.objects.create(
            product=self.prod_ca,
            country=self.country_ca,
            doc_type=self.dt_sds,
            title="Terra Vega SDS Canada",
            file=SimpleUploadedFile("terra_vega_sds_ca.pdf", b"%PDF-1.4 CA SDS", content_type="application/pdf"),
            status=Document.Status.PUBLISHED,
        )
        self.doc_pkg_ca_pub = Document.objects.create(
            package=self.pkg_1l,
            country=self.country_ca,
            doc_type=self.dt_doc,
            title="1L Bottle DoC Canada",
            file=SimpleUploadedFile("doc_1l_ca.pdf", b"%PDF-1.4 CA DOC", content_type="application/pdf"),
            status=Document.Status.PUBLISHED,
        )
        self.doc_ca_unpub = Document.objects.create(
            product=self.prod_ca,
            country=self.country_ca,
            doc_type=self.dt_doc,
            title="Unpublished Draft CA",
            file=SimpleUploadedFile("draft_ca.pdf", b"%PDF-1.4 DRAFT", content_type="application/pdf"),
            status=Document.Status.PENDING_REVIEW,
        )
        self.doc_de_pub = Document.objects.create(
            product=self.prod_de,
            country=self.country_de,
            doc_type=self.dt_sds,
            title="Germany SDS",
            file=SimpleUploadedFile("terra_vega_sds_de.pdf", b"%PDF-1.4 DE SDS", content_type="application/pdf"),
            status=Document.Status.PUBLISHED,
        )

        self.batch_released = Batch.objects.create(
            product=self.prod_de,
            doc_type=self.dt_qcc,
            batch_number="DE-24118",
            certificate=SimpleUploadedFile("QCC_DE_24118.pdf", b"%PDF-1.4 QCC", content_type="application/pdf"),
            status=Batch.Status.RELEASED,
        )
        self.batch_quarantine = Batch.objects.create(
            product=self.prod_ca,
            doc_type=self.dt_qcc,
            batch_number="CA-99999",
            certificate=SimpleUploadedFile("QCC_CA_99999.pdf", b"%PDF-1.4 QUARANTINE", content_type="application/pdf"),
            status=Batch.Status.QUARANTINE,
        )

        self.customer = User.objects.create_user(
            email="lp_ca@northstar.ca",
            password="Password123!",
            first_name="Claire",
            last_name="Bouchard",
            phone="+1 416 555 0100",
            company_name="NorthStar LP",
            status=User.Status.ACTIVE,
            is_active=True,
        )
        self.customer.countries.set([self.country_ca])
        customer_perms = Permission.objects.filter(
            content_type__app_label="portal",
            codename__in=[
                "view_product",
                "view_document",
                "view_batch",
                "view_productcategory",
                "view_productpackaging",
            ],
        )
        self.customer.user_permissions.add(*customer_perms)
        self.client.force_login(self.customer)

    def test_customer_dashboard_shows_overview_and_counts(self):
        response = self.client.get(reverse("dashboard"))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Products Catalog")
        self.assertContains(response, "Terra Vega SDS Canada")
        self.assertNotContains(response, "Germany SDS")
        self.assertNotContains(response, "Pending LP Approvals")

    def test_products_catalog_and_detail_scoped_to_customer_entity(self):
        resp = self.client.get(reverse("products"))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "Terra Vega")
        self.assertNotContains(resp, "Germany Exclusive")

        detail = self.client.get(reverse("product_detail", args=[self.prod_ca.pk]))
        self.assertEqual(detail.status_code, 200)
        self.assertContains(detail, "Mix 50 ml per 10 L water.")
        self.assertContains(detail, "1 L Bottle")
        self.assertContains(detail, "Terra Vega SDS Canada")
        self.assertContains(detail, "1L Bottle DoC Canada")
        self.assertNotContains(detail, "Unpublished Draft CA")

        # Out-of-scope product returns 404
        blocked = self.client.get(reverse("product_detail", args=[self.prod_de.pk]))
        self.assertEqual(blocked.status_code, 404)

    def test_documents_library_preview_download_and_zip(self):
        resp = self.client.get(reverse("documents"))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "Terra Vega SDS Canada")
        self.assertContains(resp, "1L Bottle DoC Canada")
        self.assertNotContains(resp, "Unpublished Draft CA")
        self.assertNotContains(resp, "Germany SDS")

        # Preview inline & download allowed for published CA doc
        preview = self.client.get(reverse("document_preview", args=[self.doc_ca_pub.pk]))
        self.assertEqual(preview.status_code, 200)
        self.assertIn("inline", preview["Content-Disposition"])

        download = self.client.get(reverse("document_download", args=[self.doc_ca_pub.pk]))
        self.assertEqual(download.status_code, 200)
        self.assertIn("attachment", download["Content-Disposition"])

        # Unpublished or out-of-country docs return 404
        self.assertEqual(
            self.client.get(reverse("document_preview", args=[self.doc_ca_unpub.pk])).status_code,
            404,
        )
        self.assertEqual(
            self.client.get(reverse("document_download", args=[self.doc_de_pub.pk])).status_code,
            404,
        )

        # Multi-select ZIP ignores out-of-scope doc IDs and bundles only allowed ones
        zip_resp = self.client.post(
            reverse("documents_zip"),
            {"doc_ids": [str(self.doc_ca_pub.pk), str(self.doc_de_pub.pk)]},
        )
        self.assertEqual(zip_resp.status_code, 200)
        self.assertEqual(zip_resp["Content-Type"], "application/zip")
        with zipfile.ZipFile(io.BytesIO(zip_resp.content)) as zf:
            self.assertEqual(len(zf.namelist()), 1)
            self.assertIn("terra_vega_sds_ca", zf.namelist()[0])

    def test_batches_exact_match_search_and_certificate_access(self):
        # Exact match (case-insensitive) succeeds even across countries for released batches
        resp = self.client.get(reverse("batches"), {"batch": "de-24118"})
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "DE-24118")
        self.assertContains(resp, "Germany Exclusive")

        # Partial match does not return results
        partial = self.client.get(reverse("batches"), {"batch": "24118"})
        self.assertEqual(partial.status_code, 200)
        self.assertContains(partial, "No released batch certificate matched")

        # Quarantined batch is hidden from customers
        quarantined = self.client.get(reverse("batches"), {"batch": "CA-99999"})
        self.assertEqual(quarantined.status_code, 200)
        self.assertContains(quarantined, "No released batch certificate matched")
        self.assertEqual(
            self.client.get(reverse("batch_certificate_download", args=[self.batch_quarantine.pk])).status_code,
            404,
        )

        # Released certificate downloads cleanly
        cert = self.client.get(reverse("batch_certificate_download", args=[self.batch_released.pk]))
        self.assertEqual(cert.status_code, 200)
        self.assertIn("attachment", cert["Content-Disposition"])

    def test_profile_update_and_password_change(self):
        resp = self.client.post(
            reverse("profile"),
            {
                "action": "update_profile",
                "first_name": "Claire-Marie",
                "last_name": "Bouchard",
                "phone": "+1 416 555 0199",
                "company_name": "NorthStar Growers",
            },
        )
        self.assertRedirects(resp, reverse("profile"))
        self.customer.refresh_from_db()
        self.assertEqual(self.customer.first_name, "Claire-Marie")
        self.assertEqual(self.customer.company_name, "NorthStar Growers")

        pw_resp = self.client.post(
            reverse("profile"),
            {
                "action": "change_password",
                "current_password": "Password123!",
                "new_password": "NewStrongPassword99!",
                "confirm_password": "NewStrongPassword99!",
            },
        )
        self.assertRedirects(pw_resp, reverse("profile"))
        self.customer.refresh_from_db()
        self.assertTrue(self.customer.check_password("NewStrongPassword99!"))


class EntitiesAndCountriesTests(TestCase):
    """Tests for LegalEntity & Country CRUD and permissions on /entities/."""

    def setUp(self):
        self.admin = User.objects.create_superuser(
            email="admin@canna.com",
            password="AdminPassword123!",
        )
        self.entity = LegalEntity.objects.create(
            code="CANNA-CA",
            name="CANNA Canada Corp.",
        )
        self.entity_alt = LegalEntity.objects.create(
            code="CANNA-INTL",
            name="CANNA International NV",
        )
        self.country = Country.objects.create(
            code="CA",
            name="Canada",
            legal_entity=self.entity,
        )
        self.customer = User.objects.create_user(
            email="lp@canna.com",
            password="UserPassword123!",
            status=User.Status.ACTIVE,
            is_active=True,
        )
        self.customer.countries.set([self.country])

    def test_customer_cannot_access_entities_page(self):
        self.client.force_login(self.customer)
        self.assertEqual(self.client.get(reverse("entities")).status_code, 403)

    def test_readonly_user_can_view_but_cannot_mutate_entities(self):
        perm_view_le = Permission.objects.get(
            content_type__app_label="portal", codename="view_legalentity"
        )
        self.customer.user_permissions.add(perm_view_le)
        self.client.force_login(self.customer)

        resp = self.client.get(reverse("entities"))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "CANNA Canada Corp.")
        self.assertNotContains(resp, "+ Add Entity")

        create_resp = self.client.post(
            reverse("entity_create"),
            {"code": "CANNA-FR", "name": "CANNA France"},
        )
        self.assertEqual(create_resp.status_code, 403)

    def test_admin_can_create_and_edit_legal_entity_and_country(self):
        self.client.force_login(self.admin)

        # Create entity
        resp = self.client.post(
            reverse("entity_create"),
            {"code": "canna-de", "name": "CANNA Deutschland GmbH"},
        )
        self.assertRedirects(resp, reverse("entities"))
        entity_de = LegalEntity.objects.get(code="CANNA-DE")
        self.assertEqual(entity_de.name, "CANNA Deutschland GmbH")

        # Duplicate code fails validation and reopens modal
        dup = self.client.post(
            reverse("entity_create"),
            {"code": "CANNA-DE", "name": "Duplicate"},
        )
        self.assertEqual(dup.status_code, 200)
        self.assertContains(dup, "already exists")

        # Edit entity
        edit_resp = self.client.post(
            reverse("entity_edit", args=[entity_de.pk]),
            {"code": "CANNA-DE", "name": "CANNA Germany GmbH"},
        )
        self.assertRedirects(edit_resp, reverse("entities"))
        entity_de.refresh_from_db()
        self.assertEqual(entity_de.name, "CANNA Germany GmbH")

        # Create country
        c_resp = self.client.post(
            reverse("country_create"),
            {"code": "nl", "name": "Netherlands", "legal_entity": str(self.entity_alt.pk)},
        )
        self.assertRedirects(c_resp, reverse("entities"))
        nl = Country.objects.get(code="NL")
        self.assertEqual(nl.legal_entity, self.entity_alt)

        # Edit country re-syncs customer's derived legal_entities
        c_edit = self.client.post(
            reverse("country_edit", args=[self.country.code]),
            {"name": "Canada Updated", "legal_entity": str(self.entity_alt.pk)},
        )
        self.assertRedirects(c_edit, reverse("entities"))
        self.country.refresh_from_db()
        self.assertEqual(self.country.name, "Canada Updated")
        self.assertEqual(
            list(self.customer.legal_entities.values_list("code", flat=True)),
            ["CANNA-INTL"],
        )

    def test_delete_protected_entity_shows_error_and_unlinked_deletes(self):
        self.client.force_login(self.admin)

        # Entity with linked country cannot be deleted
        del_protected = self.client.post(
            reverse("entity_delete", args=[self.entity.pk]),
            follow=True,
        )
        self.assertEqual(del_protected.status_code, 200)
        self.assertContains(del_protected, "Cannot delete")
        self.assertTrue(LegalEntity.objects.filter(pk=self.entity.pk).exists())

        # Delete unlinked country and verify user legal_entities re-sync
        del_country = self.client.post(
            reverse("country_delete", args=[self.country.code]),
            follow=True,
        )
        self.assertEqual(del_country.status_code, 200)
        self.assertFalse(Country.objects.filter(code="CA").exists())
        self.assertEqual(list(self.customer.legal_entities.all()), [])

        # Now unlinked entity deletes cleanly
        del_entity = self.client.post(
            reverse("entity_delete", args=[self.entity.pk]),
            follow=True,
        )
        self.assertEqual(del_entity.status_code, 200)
        self.assertFalse(LegalEntity.objects.filter(pk=self.entity.pk).exists())


class SeedPortalAndPermissionsTests(TestCase):
    """Tests for seed_portal, approval default permissions, and superuser-only Permissions Matrix."""

    def setUp(self):
        self.superuser = User.objects.create_superuser(
            email="superadmin@canna.com",
            password="SuperPassword123!",
        )

    def test_seed_portal_is_idempotent(self):
        call_command("seed_portal")
        call_command("seed_portal")

        self.assertEqual(
            set(Group.objects.values_list("name", flat=True)),
            {"Global Admin", "DM Role", "BU User", "Supplier", "Customer (LP User)"},
        )
        self.assertEqual(
            set(DocumentType.objects.values_list("code", flat=True)),
            {"SDS", "TDS", "DOC", "REG_CERT", "QCC"},
        )
        self.assertEqual(LegalEntity.objects.count(), 5)
        self.assertEqual(Country.objects.count(), 6)

    def test_approve_user_grants_customer_permissions_independent_of_group_name(self):
        call_command("seed_portal")
        ca = Country.objects.get(code="CA")
        pending = User.objects.create_user(
            email="pending_lp@canna.com",
            password="Password123!",
            status=User.Status.PENDING_APPROVAL,
            is_active=True,
        )
        pending.countries.set([ca])

        # Rename the seeded Customer group to prove access doesn't depend on group names
        grp = Group.objects.get(name="Customer (LP User)")
        grp.name = "Renamed Buyers"
        grp.save()
        pending.groups.add(grp)

        self.client.force_login(self.superuser)
        resp = self.client.post(reverse("user_approve", args=[pending.pk]))
        self.assertRedirects(resp, f"{reverse('users')}?status=pending_approval")

        pending = User.objects.get(pk=pending.pk)
        self.assertEqual(pending.status, User.Status.ACTIVE)
        self.assertTrue(pending.has_perm("portal.view_product"))
        self.assertTrue(pending.has_perm("portal.view_document"))
        self.assertTrue(pending.has_perm("portal.view_batch"))

        self.client.force_login(pending)
        self.assertEqual(self.client.get(reverse("products")).status_code, 200)
        self.assertEqual(self.client.get(reverse("documents")).status_code, 200)
        self.assertEqual(self.client.get(reverse("batches")).status_code, 200)

    def test_only_superuser_can_create_groups_and_map_permissions(self):
        call_command("seed_portal")
        non_super = User.objects.create_user(
            email="manager@canna.com",
            password="Password123!",
            status=User.Status.ACTIVE,
            is_active=True,
        )
        view_group_perm = Permission.objects.get(
            content_type__app_label="auth", codename="view_group"
        )
        non_super.user_permissions.add(view_group_perm)

        # Non-superuser with view_group can view matrix read-only, but cannot create/save
        self.client.force_login(non_super)
        view_resp = self.client.get(reverse("permissions_matrix"))
        self.assertEqual(view_resp.status_code, 200)
        self.assertNotContains(view_resp, "+ Create Group")

        self.assertEqual(
            self.client.post(reverse("group_create"), {"name": "Unauthorized Group"}).status_code,
            403,
        )
        customer_grp = Group.objects.get(name="Customer (LP User)")
        self.assertEqual(
            self.client.post(
                reverse("permissions_matrix_save", args=[customer_grp.pk]),
                {"permissions": []},
            ).status_code,
            403,
        )

        # Superuser can create a new group and map module permissions + sync members
        self.client.force_login(self.superuser)
        create_resp = self.client.post(
            reverse("group_create"),
            {"name": "Regional Auditor", "copy_from": str(customer_grp.pk)},
        )
        auditor_grp = Group.objects.get(name="Regional Auditor")
        self.assertRedirects(
            create_resp,
            f"{reverse('permissions_matrix')}?group={auditor_grp.pk}",
        )
        self.assertEqual(auditor_grp.permissions.count(), customer_grp.permissions.count())

        member = User.objects.create_user(
            email="auditor@canna.com",
            password="Password123!",
            status=User.Status.ACTIVE,
            is_active=True,
        )
        member.groups.add(auditor_grp)

        perm_activity = Permission.objects.get(
            content_type__app_label="portal", codename="view_activity_log"
        )
        save_resp = self.client.post(
            reverse("permissions_matrix_save", args=[auditor_grp.pk]),
            {"permissions": [str(perm_activity.pk)], "sync_members": "1"},
        )
        self.assertRedirects(
            save_resp,
            f"{reverse('permissions_matrix')}?group={auditor_grp.pk}",
        )
        self.assertEqual(
            list(auditor_grp.permissions.values_list("codename", flat=True)),
            ["view_activity_log"],
        )
        member = User.objects.get(pk=member.pk)
        self.assertTrue(member.has_perm("portal.view_activity_log"))
        self.assertFalse(member.has_perm("portal.view_product"))

    def test_global_admin_can_view_and_edit_permissions_but_cannot_create_groups(self):
        call_command("seed_portal")
        global_admin_grp = Group.objects.get(name="Global Admin")
        global_admin = User.objects.create_user(
            email="global_admin@canna.com",
            password="Password123!",
            status=User.Status.ACTIVE,
            is_active=True,
            is_superuser=False,
        )
        global_admin.groups.add(global_admin_grp)
        global_admin.user_permissions.set(global_admin_grp.permissions.all())

        self.client.force_login(global_admin)

        # Global Admin sees Permissions page and Save Permissions, but NOT + Create Group
        resp = self.client.get(reverse("permissions_matrix"))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "Save Permissions")
        self.assertNotContains(resp, "+ Create Group")

        # Global Admin cannot create a new group
        self.assertEqual(
            self.client.post(reverse("group_create"), {"name": "Blocked Group"}).status_code,
            403,
        )

        # Global Admin can edit permissions on an existing group
        supplier_grp = Group.objects.get(name="Supplier")
        perm_view_prod = Permission.objects.get(
            content_type__app_label="portal", codename="view_product"
        )
        save_resp = self.client.post(
            reverse("permissions_matrix_save", args=[supplier_grp.pk]),
            {"permissions": [str(perm_view_prod.pk)]},
        )
        self.assertRedirects(
            save_resp,
            f"{reverse('permissions_matrix')}?group={supplier_grp.pk}",
        )
        self.assertEqual(
            list(supplier_grp.permissions.values_list("codename", flat=True)),
            ["view_product"],
        )


class MasterDataAndCatalogManagementTests(TestCase):
    """Tests for Phase 2 UI: Categories, Packaging Variants, Products CRUD, and Document Types."""

    def setUp(self):
        call_command("seed_portal")
        self.entity_ca = LegalEntity.objects.get(code="CANNA-CA")
        self.entity_de = LegalEntity.objects.get(code="CANNA-DE")
        self.country_ca = Country.objects.get(code="CA")

        dm_grp = Group.objects.get(name="DM Role")
        self.dm_user = User.objects.create_user(
            email="dm_ca@canna.com",
            password="Password123!",
            status=User.Status.ACTIVE,
            is_active=True,
        )
        self.dm_user.groups.add(dm_grp)
        self.dm_user.user_permissions.set(dm_grp.permissions.all())
        self.dm_user.countries.set([self.country_ca])

        cust_grp = Group.objects.get(name="Customer (LP User)")
        self.customer = User.objects.create_user(
            email="cust_ca@canna.com",
            password="Password123!",
            status=User.Status.ACTIVE,
            is_active=True,
        )
        self.customer.groups.add(cust_grp)
        self.customer.user_permissions.set(cust_grp.permissions.all())
        self.customer.countries.set([self.country_ca])

    def test_dm_can_crud_categories_and_packaging_scoped_to_entity(self):
        self.client.force_login(self.dm_user)

        # Create Category
        cat_resp = self.client.post(
            reverse("product_category_create"),
            {
                "code": "substrates",
                "name": "Substrates",
                "description": "Growing media",
                "legal_entities": [str(self.entity_ca.pk)],
            },
        )
        self.assertRedirects(cat_resp, reverse("product_categories"))
        cat = ProductCategory.objects.get(code="SUBSTRATES")
        self.assertEqual(list(cat.legal_entities.all()), [self.entity_ca])

        # Edit Category
        edit_cat = self.client.post(
            reverse("product_category_edit", args=[cat.pk]),
            {
                "code": "SUBSTRATES",
                "name": "Substrates & Coco",
                "description": "Updated",
                "legal_entities": [str(self.entity_ca.pk)],
            },
        )
        self.assertRedirects(edit_cat, reverse("product_categories"))
        cat.refresh_from_db()
        self.assertEqual(cat.name, "Substrates & Coco")

        # Create Packaging Variant
        pkg_resp = self.client.post(
            reverse("product_packaging_create"),
            {
                "code": "20l",
                "name": "20 L Jerrycan",
                "description": "20 L",
                "legal_entities": [str(self.entity_ca.pk)],
            },
        )
        self.assertRedirects(pkg_resp, reverse("product_packaging"))
        pkg = ProductPackaging.objects.get(code="20L")

        # Edit Packaging Variant
        edit_pkg = self.client.post(
            reverse("product_packaging_edit", args=[pkg.pk]),
            {
                "code": "20L",
                "name": "20 L Canister",
                "description": "Updated",
                "legal_entities": [str(self.entity_ca.pk)],
            },
        )
        self.assertRedirects(edit_pkg, reverse("product_packaging"))
        pkg.refresh_from_db()
        self.assertEqual(pkg.name, "20 L Canister")

        # Customer cannot mutate categories or packaging
        self.client.force_login(self.customer)
        self.assertEqual(
            self.client.post(reverse("product_category_create"), {}).status_code, 403
        )
        self.assertEqual(
            self.client.post(reverse("product_packaging_create"), {}).status_code, 403
        )

    def test_products_crud_permissions_and_archive_visibility(self):
        cat = ProductCategory.objects.create(code="BASE", name="Base Nutrients")
        cat.legal_entities.add(self.entity_ca)
        pkg = ProductPackaging.objects.create(code="1L", name="1 L Bottle")
        pkg.legal_entities.add(self.entity_ca)

        # Customer gets 403 on create & edit
        self.client.force_login(self.customer)
        self.assertEqual(self.client.get(reverse("product_create")).status_code, 403)

        # DM Role can create, edit, and archive product
        self.client.force_login(self.dm_user)
        self.assertEqual(self.client.get(reverse("product_create")).status_code, 200)
        create_resp = self.client.post(
            reverse("product_create"),
            {
                "product_code": "cn-tv-001",
                "name": "Terra Vega",
                "category": str(cat.pk),
                "legal_entities": [str(self.entity_ca.pk)],
                "packaging": [str(pkg.pk)],
                "short_description": "Vegetative nutrient",
                "description": "Full description",
                "usage_instructions": "Mix 50 ml per 10 L",
                "is_active": "on",
            },
        )
        prod = Product.objects.get(product_code="CN-TV-001")
        self.assertRedirects(create_resp, reverse("product_detail", args=[prod.pk]))
        self.assertTrue(prod.is_active)

        # Edit product
        edit_resp = self.client.post(
            reverse("product_edit", args=[prod.pk]),
            {
                "product_code": "CN-TV-001",
                "name": "Terra Vega Pro",
                "category": str(cat.pk),
                "legal_entities": [str(self.entity_ca.pk)],
                "packaging": [str(pkg.pk)],
                "short_description": "Updated",
                "description": "Updated desc",
                "usage_instructions": "Mix 40 ml per 10 L",
                "is_active": "on",
            },
        )
        self.assertRedirects(edit_resp, reverse("product_detail", args=[prod.pk]))
        prod.refresh_from_db()
        self.assertEqual(prod.name, "Terra Vega Pro")

        # Archive product via toggle-active
        toggle_resp = self.client.post(reverse("product_toggle_active", args=[prod.pk]))
        self.assertRedirects(toggle_resp, reverse("products"))
        prod.refresh_from_db()
        self.assertFalse(prod.is_active)

        # Customer cannot view archived product; DM still can
        self.assertEqual(
            self.client.get(reverse("product_detail", args=[prod.pk])).status_code, 200
        )
        self.client.force_login(self.customer)
        self.assertEqual(
            self.client.get(reverse("product_detail", args=[prod.pk])).status_code, 404
        )
        self.assertEqual(
            self.client.get(reverse("product_edit", args=[prod.pk])).status_code, 403
        )

    def test_document_types_crud_and_tag_booleans(self):
        self.client.force_login(self.dm_user)

        resp = self.client.get(reverse("document_types"))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "Safety Data Sheet (SDS)")

        create_resp = self.client.post(
            reverse("document_type_create"),
            {
                "code": "coa",
                "name": "Certificate of Analysis",
                "description": "Lot lab report",
                "has_batch_no": "on",
                "has_product": "on",
            },
        )
        self.assertRedirects(create_resp, reverse("document_types"))
        dt = DocumentType.objects.get(code="COA")
        self.assertTrue(dt.has_batch_no)
        self.assertFalse(dt.has_country)
        self.assertTrue(dt.has_product)
        self.assertFalse(dt.has_packaging)

        edit_resp = self.client.post(
            reverse("document_type_edit", args=[dt.pk]),
            {
                "code": "COA",
                "name": "Certificate of Analysis (Updated)",
                "description": "Lot lab report",
                "has_batch_no": "on",
                "has_country": "on",
                "has_product": "on",
            },
        )
        self.assertRedirects(edit_resp, reverse("document_types"))
        dt.refresh_from_db()
        self.assertEqual(dt.name, "Certificate of Analysis (Updated)")
        self.assertTrue(dt.has_country)

        # DM lacks delete_documenttype by default; Customer lacks view_documenttype
        self.assertEqual(
            self.client.post(reverse("document_type_delete", args=[dt.pk])).status_code,
            403,
        )
        self.client.force_login(self.customer)
        self.assertEqual(self.client.get(reverse("document_types")).status_code, 403)
