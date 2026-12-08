from django.contrib.auth.models import Group, Permission
from django.core.management.base import BaseCommand
from django.db import transaction

from portal.models import Country, DocumentType, LegalEntity

ROLE_PERMISSION_MAP = {
    "Global Admin": "__all__",
    "DM Role": [
        "view_legalentity",
        "view_country",
        "view_activity_log",
        "view_user",
        "view_productcategory",
        "add_productcategory",
        "change_productcategory",
        "view_product",
        "add_product",
        "change_product",
        "view_productpackaging",
        "add_productpackaging",
        "change_productpackaging",
        "view_documenttype",
        "add_documenttype",
        "change_documenttype",
        "view_document",
        "change_document",
        "delete_document",
        "publish_document",
        "view_batch",
        "view_batchuploadqueue",
        "add_batchuploadqueue",
        "change_batchuploadqueue",
    ],
    "BU User": [
        "view_legalentity",
        "view_country",
        "view_activity_log",
        "view_user",
        "change_user",
        "invite_user",
        "approve_user",
        "view_productcategory",
        "view_product",
        "view_productpackaging",
        "view_documenttype",
        "view_document",
        "publish_document",
        "view_batch",
    ],
    "Supplier": [
        "view_product",
        "view_productpackaging",
        "view_documenttype",
        "view_document",
        "add_document",
    ],
    "Customer (LP User)": [
        "view_productcategory",
        "view_product",
        "view_productpackaging",
        "view_document",
        "view_batch",
    ],
}

STARTER_DOCUMENT_TYPES = [
    {
        "code": "SDS",
        "name": "Safety Data Sheet (SDS)",
        "description": "Regional chemical safety, handling, storage, and hazard communication sheet mapped per Product and Country.",
        "has_batch_no": False,
        "has_country": True,
        "has_product": True,
        "has_packaging": False,
    },
    {
        "code": "TDS",
        "name": "Technical Data Sheet / PDS (TDS)",
        "description": "Technical specification, analytical profile, and usage documentation mapped per Product and Country.",
        "has_batch_no": False,
        "has_country": True,
        "has_product": True,
        "has_packaging": False,
    },
    {
        "code": "DOC",
        "name": "Declaration of Conformity (DoC)",
        "description": "Packaging container and closure compliance declaration mapped per Packaging Variant and Country.",
        "has_batch_no": False,
        "has_country": True,
        "has_product": False,
        "has_packaging": True,
    },
    {
        "code": "REG_CERT",
        "name": "Registration Certificate",
        "description": "Official national agricultural / fertilizer registration certificate mapped per Product and Country.",
        "has_batch_no": False,
        "has_country": True,
        "has_product": True,
        "has_packaging": False,
    },
    {
        "code": "QCC",
        "name": "Quality Control Certificate",
        "description": "Lot-specific Quality Control Certificate linked to a finished production Batch.",
        "has_batch_no": True,
        "has_country": False,
        "has_product": True,
        "has_packaging": False,
    },
]

SAMPLE_LEGAL_ENTITIES = [
    {"code": "CANNA-CA", "name": "CANNA Canada Corp."},
    {"code": "CANNA-DE", "name": "CANNA Deutschland GmbH"},
    {"code": "CANNA-FR", "name": "CANNA France Sarl"},
    {"code": "CANNA-ES", "name": "CANNA Espana Fertilizantes S.L."},
    {"code": "CANNA-INTL", "name": "CANNA International NV"},
]

SAMPLE_COUNTRIES = [
    {"code": "CA", "name": "Canada", "entity_code": "CANNA-CA"},
    {"code": "DE", "name": "Germany", "entity_code": "CANNA-DE"},
    {"code": "FR", "name": "France", "entity_code": "CANNA-FR"},
    {"code": "ES", "name": "Spain", "entity_code": "CANNA-ES"},
    {"code": "NL", "name": "Netherlands", "entity_code": "CANNA-INTL"},
    {"code": "GB", "name": "United Kingdom", "entity_code": "CANNA-INTL"},
]


class Command(BaseCommand):
    help = "Idempotently seed default Django Groups/permissions, DocumentTypes, LegalEntities, and Countries."

    @transaction.atomic
    def handle(self, *args, **options):
        portal_perms = {
            p.codename: p
            for p in Permission.objects.filter(content_type__app_label="portal")
        }
        group_admin_perms = list(
            Permission.objects.filter(
                content_type__app_label="auth",
                codename__in=("view_group", "change_group"),
            )
        )
        all_global_admin_perms = list(portal_perms.values()) + group_admin_perms

        for role_name, spec in ROLE_PERMISSION_MAP.items():
            group, created = Group.objects.get_or_create(name=role_name)
            if spec == "__all__":
                group.permissions.set(all_global_admin_perms)
            else:
                group.permissions.set(
                    [portal_perms[code] for code in spec if code in portal_perms]
                )
            action = "Created" if created else "Updated"
            self.stdout.write(f"Group {action}: {group.name} ({group.permissions.count()} perms)")

        for dt_data in STARTER_DOCUMENT_TYPES:
            dt, created = DocumentType.objects.update_or_create(
                code=dt_data["code"],
                defaults={
                    "name": dt_data["name"],
                    "description": dt_data["description"],
                    "has_batch_no": dt_data["has_batch_no"],
                    "has_country": dt_data["has_country"],
                    "has_product": dt_data["has_product"],
                    "has_packaging": dt_data["has_packaging"],
                },
            )
            action = "Created" if created else "Updated"
            self.stdout.write(f"DocumentType {action}: {dt.code}")

        entities_by_code = {}
        for le_data in SAMPLE_LEGAL_ENTITIES:
            le, created = LegalEntity.objects.get_or_create(
                code=le_data["code"],
                defaults={"name": le_data["name"]},
            )
            entities_by_code[le.code] = le
            action = "Created" if created else "Exists"
            self.stdout.write(f"LegalEntity {action}: {le.code}")

        for c_data in SAMPLE_COUNTRIES:
            c, created = Country.objects.get_or_create(
                code=c_data["code"],
                defaults={
                    "name": c_data["name"],
                    "legal_entity": entities_by_code[c_data["entity_code"]],
                },
            )
            action = "Created" if created else "Exists"
            self.stdout.write(f"Country {action}: {c.code}")

        self.stdout.write(self.style.SUCCESS("Portal seed completed successfully."))
