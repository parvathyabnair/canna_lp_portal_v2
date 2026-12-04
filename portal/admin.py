from django.contrib import admin
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin
from django.utils.translation import gettext_lazy as _

from .models import (
    Batch,
    BatchUploadQueue,
    Country,
    Document,
    DocumentType,
    IncomingMailConfig,
    LegalEntity,
    OutgoingMailConfig,
    Product,
    ProductCategory,
    ProductPackaging,
    User,
)


class CountryInline(admin.TabularInline):
    model = Country
    extra = 1
    fields = ("code", "name")


@admin.register(LegalEntity)
class LegalEntityAdmin(admin.ModelAdmin):
    list_display = ("code", "name", "created_at")
    search_fields = ("code", "name")
    inlines = [CountryInline]


@admin.register(Country)
class CountryAdmin(admin.ModelAdmin):
    list_display = ("code", "name", "legal_entity", "created_at")
    list_filter = ("legal_entity",)
    search_fields = ("code", "name")


@admin.register(User)
class UserAdmin(BaseUserAdmin):
    ordering = ("email",)
    list_display = (
        "email",
        "company_name",
        "status",
        "is_staff",
        "is_active",
    )
    list_filter = ("status", "countries", "legal_entities", "is_staff", "is_active")
    search_fields = ("email", "company_name", "first_name", "last_name")
    filter_horizontal = ("countries", "groups", "user_permissions")
    readonly_fields = ("legal_entities",)

    fieldsets = (
        (None, {"fields": ("email", "password")}),
        (
            _("Profile & Organization"),
            {
                "fields": (
                    "company_name",
                    "first_name",
                    "last_name",
                    "phone",
                    "countries",
                    "legal_entities",
                )
            },
        ),
        (
            _("Approval & Status"),
            {
                "fields": (
                    "status",
                    "approved_by",
                    "approved_at",
                    "rejected_by",
                    "rejected_at",
                    "rejection_reason",
                )
            },
        ),
        (
            _("Permissions"),
            {
                "fields": (
                    "is_active",
                    "is_staff",
                    "is_superuser",
                    "groups",
                    "user_permissions",
                )
            },
        ),
        (_("Important dates"), {"fields": ("last_login", "date_joined")}),
    )

    add_fieldsets = (
        (
            None,
            {
                "classes": ("wide",),
                "fields": (
                    "email",
                    "company_name",
                    "countries",
                    "status",
                    "password1",
                    "password2",
                ),
            },
        ),
    )


@admin.register(DocumentType)
class DocumentTypeAdmin(admin.ModelAdmin):
    list_display = (
        "code",
        "name",
        "has_batch_no",
        "has_country",
        "has_product",
        "has_packaging",
    )
    search_fields = ("code", "name")


@admin.register(ProductCategory)
class ProductCategoryAdmin(admin.ModelAdmin):
    list_display = ("code", "name", "created_at")
    list_filter = ("legal_entities",)
    search_fields = ("code", "name")
    filter_horizontal = ("legal_entities",)


@admin.register(ProductPackaging)
class ProductPackagingAdmin(admin.ModelAdmin):
    list_display = ("code", "name", "created_at")
    list_filter = ("legal_entities",)
    search_fields = ("code", "name")
    filter_horizontal = ("legal_entities",)


@admin.register(Product)
class ProductAdmin(admin.ModelAdmin):
    list_display = ("product_code", "name", "category", "is_active", "created_at")
    list_filter = ("category", "legal_entities", "is_active")
    search_fields = ("product_code", "name")
    filter_horizontal = ("legal_entities", "packaging")


@admin.register(Document)
class DocumentAdmin(admin.ModelAdmin):
    list_display = ("title", "doc_type", "product", "country", "status", "published_at")
    list_filter = ("status", "doc_type", "country")
    search_fields = ("title", "product__name", "product__product_code")


@admin.register(Batch)
class BatchAdmin(admin.ModelAdmin):
    list_display = (
        "batch_number",
        "product",
        "doc_type",
        "status",
        "production_date",
        "expiry_date",
    )
    list_filter = ("status", "doc_type", "product")
    search_fields = ("batch_number", "product__name", "product__product_code")


@admin.register(BatchUploadQueue)
class BatchUploadQueueAdmin(admin.ModelAdmin):
    list_display = (
        "filename",
        "status",
        "extracted_batch_number",
        "matched_product",
        "matched_batch",
        "created_at",
    )
    list_filter = ("status", "doc_type")
    search_fields = ("filename", "extracted_batch_number")


@admin.register(OutgoingMailConfig)
class OutgoingMailConfigAdmin(admin.ModelAdmin):
    list_display = ("name", "host", "port", "username", "is_active")
    list_filter = ("is_active",)
    search_fields = ("name", "host", "username")


@admin.register(IncomingMailConfig)
class IncomingMailConfigAdmin(admin.ModelAdmin):
    list_display = ("name", "username", "is_active")
    list_filter = ("is_active",)
    search_fields = ("name", "username", "url")
