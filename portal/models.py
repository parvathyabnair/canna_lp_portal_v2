import uuid

from django.conf import settings
from django.contrib.auth.models import (
    AbstractBaseUser,
    BaseUserManager,
    PermissionsMixin,
)
from django.db import models
from django.db.models.signals import m2m_changed, post_save
from django.dispatch import receiver
from django.utils import timezone
from django.utils.translation import gettext_lazy as _


class AuditModel(models.Model):
    """
    Abstract base model providing full 4-column audit trail across all domain entities.
    Tracks user attribution and chronological timestamps.
    """

    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="%(app_label)s_%(class)s_created",
        help_text=_("User who created this record"),
    )
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="%(app_label)s_%(class)s_updated",
        help_text=_("User who last updated this record"),
    )
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        abstract = True


class LegalEntity(AuditModel):
    """
    Represents registered corporate entities governing one or more operating countries.
    Supports both 1:1 (e.g. CANNA Deutschland GmbH -> DE) and 1:N
    (e.g. CANNA International NV -> NL, GB) associations via Country.legal_entity.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    code = models.CharField(max_length=50, unique=True, db_index=True)
    name = models.CharField(max_length=150)

    class Meta:
        db_table = "legal_entities"
        ordering = ["name"]
        verbose_name_plural = "Legal Entities"

    def __str__(self):
        return f"{self.name} ({self.code})"


class Country(AuditModel):
    """
    Primary organizational and regulatory document segregation level.
    Each country is governed by a LegalEntity.
    """

    code = models.CharField(max_length=2, primary_key=True)
    name = models.CharField(max_length=100)
    legal_entity = models.ForeignKey(
        LegalEntity,
        on_delete=models.PROTECT,
        related_name="countries",
        help_text=_("Governing corporate legal entity"),
    )

    class Meta:
        db_table = "countries"
        ordering = ["name"]
        verbose_name_plural = "Countries"

    def __str__(self):
        return f"{self.name} ({self.code})"


class UserManager(BaseUserManager):
    """Custom manager for email-based User authentication."""

    def create_user(self, email, password=None, **extra_fields):
        """Create and save a User with the given email and password."""
        if not email:
            raise ValueError(_("The Email field must be set."))
        email = self.normalize_email(email)
        user = self.model(email=email, **extra_fields)
        user.set_password(password)
        user.save(using=self._db)
        return user

    def create_superuser(self, email, password=None, **extra_fields):
        """Create and save a SuperUser with active status and admin flags."""
        extra_fields.setdefault("is_staff", True)
        extra_fields.setdefault("is_superuser", True)
        extra_fields.setdefault("is_active", True)
        extra_fields.setdefault("status", User.Status.ACTIVE)

        if extra_fields.get("is_staff") is not True:
            raise ValueError(_("Superuser must have is_staff=True."))
        if extra_fields.get("is_superuser") is not True:
            raise ValueError(_("Superuser must have is_superuser=True."))

        return self.create_user(email, password, **extra_fields)


class User(AbstractBaseUser, PermissionsMixin, AuditModel):
    """
    Custom user model.
    """

    class Status(models.TextChoices):
        PENDING_APPROVAL = "pending_approval", _("Pending Approval")
        ACTIVE = "active", _("Active")
        INACTIVE = "inactive", _("Inactive")
        REJECTED = "rejected", _("Rejected")

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    email = models.EmailField(_("email address"), unique=True, db_index=True)
    company_name = models.CharField(max_length=255, blank=True)
    status = models.CharField(
        max_length=20,
        choices=Status.choices,
        default=Status.PENDING_APPROVAL,
        db_index=True,
    )
    legal_entities = models.ManyToManyField(
        LegalEntity,
        blank=True,
        editable=False,
        related_name="users",
        help_text=_("Auto-populated from the user's assigned countries"),
    )
    countries = models.ManyToManyField(
        Country,
        blank=True,
        related_name="users",
        help_text=_("Assigned operating countries the user can access"),
    )
    first_name = models.CharField(max_length=150, blank=True)
    last_name = models.CharField(max_length=150, blank=True)
    phone = models.CharField(max_length=50, blank=True)
    is_staff = models.BooleanField(default=False)
    is_active = models.BooleanField(default=True)
    date_joined = models.DateTimeField(default=timezone.now)
    approved_by = models.ForeignKey(
        "self",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="approved_users",
    )
    approved_at = models.DateTimeField(null=True, blank=True)
    rejected_by = models.ForeignKey(
        "self",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="rejected_users",
    )
    rejected_at = models.DateTimeField(null=True, blank=True)
    rejection_reason = models.TextField(blank=True)

    objects = UserManager()

    USERNAME_FIELD = "email"
    EMAIL_FIELD = "email"
    REQUIRED_FIELDS = []

    class Meta:
        db_table = "users"
        ordering = ["-created_at"]
        permissions = [
            ("invite_user", "Can invite LP users"),
            ("approve_user", "Can approve or reject LP users"),
            ("view_all_entities", "Can view and switch across all legal entities"),
            ("view_activity_log", "Can view recent activity log"),
        ]

    def sync_legal_entities(self):
        """Sync legal_entities from the legal entities configured on assigned countries."""
        entity_ids = (
            self.countries.values_list("legal_entity_id", flat=True).distinct()
        )
        self.legal_entities.set(entity_ids)

    def get_full_name(self):
        return f"{self.first_name} {self.last_name}".strip()

    def get_short_name(self):
        return self.first_name or self.email

    def __str__(self):
        return self.email


class DocumentType(AuditModel):
    """Master classification for all regulatory and compliance document types."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    code = models.CharField(max_length=20, unique=True, db_index=True)
    name = models.CharField(max_length=100)
    description = models.TextField(blank=True)
    has_batch_no = models.BooleanField(default=False)
    has_country = models.BooleanField(default=False)
    has_product = models.BooleanField(default=False)
    has_packaging = models.BooleanField(default=False)

    class Meta:
        db_table = "document_types"
        ordering = ["name"]

    def __str__(self):
        return f"{self.name} ({self.code})"


class ProductCategory(AuditModel):
    """Product classification categories owned/shared by LegalEntity records."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    legal_entities = models.ManyToManyField(
        LegalEntity,
        related_name="categories",
    )
    code = models.CharField(max_length=50, unique=True, db_index=True)
    name = models.CharField(max_length=100)
    description = models.TextField(blank=True)

    class Meta:
        db_table = "product_categories"
        ordering = ["name"]
        verbose_name_plural = "Product Categories"

    def __str__(self):
        return f"{self.name} ({self.code})"


class ProductPackaging(AuditModel):
    """Product packaging variants (e.g., Volume or Size) owned/shared by LegalEntity records."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    legal_entities = models.ManyToManyField(
        LegalEntity,
        related_name="packagings",
    )
    code = models.CharField(max_length=50, unique=True, db_index=True)
    name = models.CharField(max_length=100)
    description = models.TextField(blank=True)

    class Meta:
        db_table = "product_packaging"
        ordering = ["name"]
        verbose_name_plural = "Product Packagings"

    def __str__(self):
        return f"{self.name} ({self.code})"


class Product(AuditModel):
    """Master product catalog owned by one or more LegalEntity records."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    legal_entities = models.ManyToManyField(
        LegalEntity,
        related_name="products",
    )
    category = models.ForeignKey(
        ProductCategory,
        on_delete=models.PROTECT,
        related_name="products",
    )
    packaging = models.ManyToManyField(
        ProductPackaging,
        blank=True,
        related_name="products",
    )
    product_code = models.CharField(max_length=50, unique=True, db_index=True)
    name = models.CharField(max_length=255)
    short_description = models.CharField(max_length=300, blank=True)
    description = models.TextField(blank=True)
    usage_instructions = models.TextField(blank=True)
    image = models.ImageField(upload_to="products/", null=True, blank=True)
    is_active = models.BooleanField(default=True, db_index=True)

    class Meta:
        db_table = "products"
        ordering = ["name"]

    def __str__(self):
        return f"{self.name} ({self.product_code})"


class Document(AuditModel):
    """
    Compliance, safety, and regulatory documentation with lifecycle stages and
    conditional uniqueness guaranteeing at most 1 published document per
    (product, country, doc_type).
    """

    class Status(models.TextChoices):
        PENDING_REVIEW = "pending_review", _("Pending Review")
        PUBLISHED = "published", _("Published")
        UNPUBLISHED = "unpublished", _("Unpublished")

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    product = models.ForeignKey(
        Product,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="documents",
    )
    package = models.ForeignKey(
        ProductPackaging,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="documents",
    )
    country = models.ForeignKey(
        Country,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="documents",
    )
    doc_type = models.ForeignKey(
        DocumentType,
        to_field="code",
        on_delete=models.PROTECT,
        related_name="documents",
    )
    title = models.CharField(max_length=255)
    file = models.FileField(upload_to="documents/")
    status = models.CharField(
        max_length=20,
        choices=Status.choices,
        default=Status.PENDING_REVIEW,
        db_index=True,
    )
    published_at = models.DateTimeField(null=True, blank=True)
    reviewed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="reviewed_documents",
    )

    class Meta:
        db_table = "documents"
        ordering = ["-created_at"]
        permissions = [
            ("publish_document", "Can publish or unpublish documents"),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=["product", "country", "doc_type"],
                condition=models.Q(status="published"),
                name="uniq_published_document_per_product_country_type",
            )
        ]

    def __str__(self):
        return self.title


class Batch(AuditModel):
    """Finished production lots and attached Quality Control Certificates (QCC)."""

    class Status(models.TextChoices):
        RELEASED = "released", _("Released")
        QUARANTINE = "quarantine", _("Quarantine")

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    product = models.ForeignKey(
        Product,
        on_delete=models.PROTECT,
        related_name="batches",
    )
    doc_type = models.ForeignKey(
        DocumentType,
        to_field="code",
        on_delete=models.PROTECT,
        related_name="batches",
    )
    batch_number = models.CharField(max_length=100, unique=True, db_index=True)
    production_date = models.DateField(null=True, blank=True)
    expiry_date = models.DateField(null=True, blank=True)
    certificate = models.FileField(upload_to="certificates/", null=True, blank=True)
    status = models.CharField(
        max_length=50,
        choices=Status.choices,
        default=Status.RELEASED,
        db_index=True,
    )

    class Meta:
        db_table = "batches"
        ordering = ["-created_at"]
        verbose_name_plural = "Batches"

    def __str__(self):
        return self.batch_number


class BatchUploadQueue(AuditModel):
    """Automated ingestion queue for batch certificate PDFs."""

    class Status(models.TextChoices):
        PENDING = "pending", _("Pending")
        PARSED = "parsed", _("Parsed")
        PROCESSED = "processed", _("Processed")
        FAILED = "failed", _("Failed")

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    filename = models.CharField(max_length=255)
    file = models.FileField(upload_to="queue/")
    status = models.CharField(
        max_length=30,
        choices=Status.choices,
        default=Status.PENDING,
        db_index=True,
    )
    extracted_batch_number = models.CharField(max_length=100, blank=True)
    matched_product = models.ForeignKey(
        Product,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="batch_upload_queue_items",
    )
    doc_type = models.ForeignKey(
        DocumentType,
        to_field="code",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="batch_upload_queue_items",
    )
    matched_batch = models.ForeignKey(
        Batch,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="upload_queue_items",
    )
    failure_reason = models.TextField(blank=True)

    class Meta:
        db_table = "batch_upload_queue"
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.filename} ({self.status})"


class OutgoingMailConfig(AuditModel):
    """SMTP configuration for outbound portal emails."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    host = models.CharField(max_length=50)
    port = models.IntegerField()
    name = models.CharField(max_length=50)
    username = models.CharField(max_length=50)
    password = models.CharField(max_length=255)
    is_active = models.BooleanField(default=True)

    class Meta:
        db_table = "outgoing_mail_configurations"
        ordering = ["name"]

    def __str__(self):
        return f"{self.name} ({self.host}:{self.port})"


class IncomingMailConfig(AuditModel):
    """IMAP configuration for inbound QCC document fetching."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    url = models.CharField(max_length=255)
    name = models.CharField(max_length=50)
    username = models.CharField(max_length=50)
    is_active = models.BooleanField(default=True)

    class Meta:
        db_table = "incoming_mail_configurations"
        ordering = ["name"]

    def __str__(self):
        return f"{self.name} ({self.username})"


@receiver(m2m_changed, sender=User.countries.through)
def sync_user_legal_entities_on_country_change(
    sender, instance, action, reverse, **kwargs
):
    """Automatically sync User.legal_entities whenever User.countries changes."""
    if action not in ("post_add", "post_remove", "post_clear"):
        return
    if reverse:
        pk_set = kwargs.get("pk_set") or set()
        for user in User.objects.filter(pk__in=pk_set):
            user.sync_legal_entities()
    else:
        instance.sync_legal_entities()


@receiver(post_save, sender=Country)
def sync_users_legal_entities_on_country_save(sender, instance, created, **kwargs):
    """Re-sync affected users' legal_entities if a Country's legal_entity changes."""
    if created:
        return
    for user in instance.users.all():
        user.sync_legal_entities()
