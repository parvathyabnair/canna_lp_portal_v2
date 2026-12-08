from django import forms
from django.contrib.auth import authenticate
from django.contrib.auth.models import Group, Permission
from django.utils.translation import gettext_lazy as _

from .models import (
    Country,
    DocumentType,
    LegalEntity,
    Product,
    ProductCategory,
    ProductPackaging,
    User,
)


_BASE_INPUT_CLASS = (
    "w-full min-h-11 rounded-lg border border-slate-300 px-3 py-2 text-sm "
    "text-slate-900 focus:border-[#00a09d] focus-visible:outline-2 "
    "focus-visible:outline-offset-2 focus-visible:outline-[#016b67]"
)


def _apply_input_classes(form, extra_classes=None):
    """Apply consistent Tailwind classes and ARIA error attributes to form widgets."""
    extra_classes = extra_classes or {}
    for name, field in form.fields.items():
        if isinstance(field.widget, (forms.CheckboxInput, forms.CheckboxSelectMultiple)):
            continue
        extra = extra_classes.get(name, "")
        existing = field.widget.attrs.get("class", "")
        field.widget.attrs["class"] = f"{_BASE_INPUT_CLASS} {extra} {existing}".strip()
        if form.is_bound and form.errors.get(name):
            field.widget.attrs["aria-invalid"] = "true"
            field.widget.attrs["aria-describedby"] = f"id_{name}_error"


def _validate_unique_upper_code(model_cls, field_name, value, instance, label):
    """Normalize a master-data code to uppercase and enforce uniqueness."""
    code = value.strip().upper()
    qs = model_cls.objects.filter(**{f"{field_name}__iexact": code})
    if instance is not None:
        qs = qs.exclude(pk=instance.pk)
    if qs.exists():
        raise forms.ValidationError(
            _("%(label)s with code '%(code)s' already exists."),
            params={"label": label, "code": code},
        )
    return code


class LoginForm(forms.Form):
    """Email and password authentication form."""

    email = forms.EmailField(
        label=_("Email address"),
        widget=forms.EmailInput(
            attrs={
                "id": "id_email",
                "autocomplete": "username",
                "spellcheck": "false",
                "enterkeyhint": "next",
                "placeholder": "user@company.com",
                "required": True,
            }
        ),
    )
    password = forms.CharField(
        label=_("Password"),
        strip=False,
        widget=forms.PasswordInput(
            attrs={
                "id": "id_password",
                "autocomplete": "current-password",
                "enterkeyhint": "done",
                "placeholder": "••••••••",
                "required": True,
            }
        ),
    )

    def __init__(self, request=None, *args, **kwargs):
        self.request = request
        self.user_cache = None
        super().__init__(*args, **kwargs)

    def clean(self):
        cleaned_data = super().clean()
        email = cleaned_data.get("email")
        password = cleaned_data.get("password")

        if email and password:
            self.user_cache = authenticate(
                self.request, username=email, password=password
            )
            if self.user_cache is None:
                raise forms.ValidationError(
                    _("Invalid email address or password."),
                    code="invalid_login",
                )
            if not self.user_cache.is_active:
                raise forms.ValidationError(
                    _("This account is inactive."),
                    code="inactive",
                )
            if (
                not self.user_cache.is_superuser
                and self.user_cache.status != User.Status.ACTIVE
            ):
                raise forms.ValidationError(
                    _("Your account is currently '%(status)s' and cannot sign in yet."),
                    code="status_blocked",
                    params={"status": self.user_cache.get_status_display()},
                )
        return cleaned_data

    def get_user(self):
        return self.user_cache


class CustomerRegistrationForm(forms.Form):
    """Customer / LP registration form for invited onboarding and access requests."""

    first_name = forms.CharField(
        label=_("First name"),
        max_length=150,
        required=True,
        widget=forms.TextInput(
            attrs={
                "id": "id_first_name",
                "autocomplete": "given-name",
                "enterkeyhint": "next",
                "placeholder": "Jane",
                "required": True,
            }
        ),
    )
    last_name = forms.CharField(
        label=_("Last name"),
        max_length=150,
        required=True,
        widget=forms.TextInput(
            attrs={
                "id": "id_last_name",
                "autocomplete": "family-name",
                "enterkeyhint": "next",
                "placeholder": "Doe",
                "required": True,
            }
        ),
    )
    email = forms.EmailField(
        label=_("Email"),
        required=True,
        widget=forms.EmailInput(
            attrs={
                "id": "id_email",
                "autocomplete": "username",
                "spellcheck": "false",
                "enterkeyhint": "next",
                "placeholder": "janedoe@canna.com",
                "required": True,
            }
        ),
    )
    phone = forms.CharField(
        label=_("Phone number"),
        max_length=50,
        required=True,
        widget=forms.TextInput(
            attrs={
                "id": "id_phone",
                "type": "tel",
                "autocomplete": "tel",
                "enterkeyhint": "next",
                "placeholder": "+1 416 555 0100",
                "required": True,
            }
        ),
    )
    country = forms.ModelChoiceField(
        label=_("Operating Country"),
        queryset=Country.objects.select_related("legal_entity").order_by("name"),
        required=True,
        empty_label=_("Select operating country"),
        widget=forms.Select(
            attrs={
                "id": "id_country",
                "autocomplete": "country-name",
                "required": True,
            }
        ),
        error_messages={"required": _("Please select your operating country.")},
    )
    password = forms.CharField(
        label=_("Password"),
        min_length=8,
        strip=False,
        required=True,
        widget=forms.PasswordInput(
            attrs={
                "id": "id_password",
                "autocomplete": "new-password",
                "minlength": "8",
                "enterkeyhint": "done",
                "placeholder": "Minimum 8 characters",
                "required": True,
            }
        ),
    )

    def __init__(self, *args, invited_user=None, **kwargs):
        self.invited_user = invited_user
        super().__init__(*args, **kwargs)
        # Allow completion even if no countries exist yet in an unseeded DB
        if not self.fields["country"].queryset.exists():
            self.fields["country"].required = False
            self.fields["country"].widget.attrs.pop("required", None)

        _apply_input_classes(
            self,
            extra_classes={"country": "bg-white", "password": "pr-14"},
        )

    def clean_email(self):
        email = User.objects.normalize_email(self.cleaned_data["email"]).strip()
        if self.invited_user is not None:
            if email.lower() != self.invited_user.email.lower():
                raise forms.ValidationError(
                    _("Please enter the invited email address (%(email)s)."),
                    params={"email": self.invited_user.email},
                )
            return self.invited_user.email
        if User.objects.filter(email__iexact=email).exists():
            raise forms.ValidationError(
                _("An account with this email address already exists.")
            )
        return email

    def save(self):
        first_name = self.cleaned_data["first_name"].strip()
        last_name = self.cleaned_data["last_name"].strip()
        phone = self.cleaned_data["phone"].strip()
        country = self.cleaned_data.get("country")
        password = self.cleaned_data["password"]

        if self.invited_user is not None:
            user = self.invited_user
            user.first_name = first_name
            user.last_name = last_name
            user.phone = phone
            user.set_password(password)
            user.status = User.Status.PENDING_APPROVAL
            user.is_active = True
            user.updated_by = user
            user.save()
        else:
            user = User.objects.create_user(
                email=self.cleaned_data["email"],
                password=password,
                first_name=first_name,
                last_name=last_name,
                phone=phone,
                status=User.Status.PENDING_APPROVAL,
                is_active=True,
                is_staff=False,
                is_superuser=False,
            )

        if country:
            user.countries.set([country])
        return user


class InviteUserForm(forms.Form):
    """Admin/BU invite form: email only mandatory, single optional country."""

    first_name = forms.CharField(label=_("First Name"), max_length=150, required=False)
    last_name = forms.CharField(label=_("Last Name"), max_length=150, required=False)
    email = forms.EmailField(label=_("Work Email"), required=True)
    phone = forms.CharField(label=_("Phone"), max_length=50, required=False)
    country = forms.ModelChoiceField(
        label=_("Assigned Country"),
        queryset=Country.objects.select_related("legal_entity").all(),
        required=False,
        empty_label=_("— Select a country (optional) —"),
        widget=forms.Select,
    )

    def clean_email(self):
        email = User.objects.normalize_email(self.cleaned_data["email"])
        if User.objects.filter(email__iexact=email).exists():
            raise forms.ValidationError(
                _("A user with this email address already exists.")
            )
        return email


class CreateUserForm(forms.Form):
    """Direct user creation form with optional Group template and per-user permissions."""

    first_name = forms.CharField(label=_("First Name"), max_length=150, required=False)
    last_name = forms.CharField(label=_("Last Name"), max_length=150, required=False)
    email = forms.EmailField(label=_("Email"), required=True)
    role = forms.ModelChoiceField(
        label=_("Role Template (Group)"),
        queryset=Group.objects.all().order_by("name"),
        required=False,
        empty_label=_("— Custom / No template —"),
    )
    permissions = forms.ModelMultipleChoiceField(
        label=_("User Permissions"),
        queryset=Permission.objects.filter(content_type__app_label="portal")
        .select_related("content_type")
        .order_by("content_type__model", "codename"),
        required=False,
        widget=forms.CheckboxSelectMultiple,
    )
    phone = forms.CharField(label=_("Phone"), max_length=50, required=False)
    password = forms.CharField(
        label=_("Initial Password"), min_length=8, strip=False, required=True
    )
    countries = forms.ModelMultipleChoiceField(
        label=_("Countries"),
        queryset=Country.objects.select_related("legal_entity").all(),
        required=False,
        widget=forms.CheckboxSelectMultiple,
    )

    def __init__(
        self,
        *args,
        role_queryset=None,
        perm_queryset=None,
        **kwargs,
    ):
        super().__init__(*args, **kwargs)
        if role_queryset is not None:
            self.fields["role"].queryset = role_queryset
        if perm_queryset is not None:
            self.fields["permissions"].queryset = perm_queryset

    def clean_email(self):
        email = User.objects.normalize_email(self.cleaned_data["email"])
        if User.objects.filter(email__iexact=email).exists():
            raise forms.ValidationError(
                _("A user with this email address already exists.")
            )
        return email


class ProfileUpdateForm(forms.Form):
    """Self-service profile contact update form for authenticated users."""

    first_name = forms.CharField(label=_("First name"), max_length=150, required=True)
    last_name = forms.CharField(label=_("Last name"), max_length=150, required=True)
    phone = forms.CharField(label=_("Phone number"), max_length=50, required=False)
    company_name = forms.CharField(
        label=_("Company name"), max_length=255, required=False
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        _apply_input_classes(self)


class CustomerPasswordChangeForm(forms.Form):
    """Self-service password change form verifying current password."""

    current_password = forms.CharField(
        label=_("Current password"),
        strip=False,
        required=True,
        widget=forms.PasswordInput(attrs={"autocomplete": "current-password"}),
    )
    new_password = forms.CharField(
        label=_("New password"),
        min_length=8,
        strip=False,
        required=True,
        widget=forms.PasswordInput(
            attrs={"autocomplete": "new-password", "placeholder": "Minimum 8 characters"}
        ),
    )
    confirm_password = forms.CharField(
        label=_("Confirm new password"),
        min_length=8,
        strip=False,
        required=True,
        widget=forms.PasswordInput(
            attrs={"autocomplete": "new-password", "placeholder": "Repeat new password"}
        ),
    )

    def __init__(self, user, *args, **kwargs):
        self.user = user
        super().__init__(*args, **kwargs)
        _apply_input_classes(self)

    def clean_current_password(self):
        current = self.cleaned_data["current_password"]
        if not self.user.check_password(current):
            raise forms.ValidationError(_("Current password is incorrect."))
        return current

    def clean(self):
        cleaned = super().clean()
        new_pw = cleaned.get("new_password")
        confirm_pw = cleaned.get("confirm_password")
        if new_pw and confirm_pw and new_pw != confirm_pw:
            self.add_error(
                "confirm_password",
                _("New password and confirmation do not match."),
            )
        return cleaned


class LegalEntityForm(forms.Form):
    """Create or update a regional CANNA LegalEntity."""

    code = forms.CharField(
        label=_("Entity Code"),
        max_length=50,
        required=True,
        widget=forms.TextInput(attrs={"placeholder": "e.g., CANNA-CA"}),
    )
    name = forms.CharField(
        label=_("Legal Entity Name"),
        max_length=150,
        required=True,
        widget=forms.TextInput(attrs={"placeholder": "e.g., CANNA Canada Corp."}),
    )

    def __init__(self, *args, instance=None, **kwargs):
        self.instance = instance
        super().__init__(*args, **kwargs)
        _apply_input_classes(self)

    def clean_code(self):
        code = self.cleaned_data["code"].strip().upper()
        qs = LegalEntity.objects.filter(code__iexact=code)
        if self.instance is not None:
            qs = qs.exclude(pk=self.instance.pk)
        if qs.exists():
            raise forms.ValidationError(
                _("A legal entity with code '%(code)s' already exists."),
                params={"code": code},
            )
        return code

    def clean_name(self):
        return self.cleaned_data["name"].strip()


class CountryForm(forms.Form):
    """Create or update an operating Country and its governing LegalEntity."""

    code = forms.CharField(
        label=_("ISO-2 Code"),
        min_length=2,
        max_length=2,
        required=True,
        widget=forms.TextInput(attrs={"placeholder": "e.g., CA", "maxlength": "2"}),
    )
    name = forms.CharField(
        label=_("Country Name"),
        max_length=100,
        required=True,
        widget=forms.TextInput(attrs={"placeholder": "e.g., Canada"}),
    )
    legal_entity = forms.ModelChoiceField(
        label=_("Governing Legal Entity"),
        queryset=LegalEntity.objects.order_by("name"),
        required=True,
        empty_label=_("Select governing legal entity"),
    )

    def __init__(self, *args, instance=None, **kwargs):
        self.instance = instance
        super().__init__(*args, **kwargs)
        if self.instance is not None:
            self.fields["code"].required = False
            self.fields["code"].widget.attrs["readonly"] = True
        _apply_input_classes(self, extra_classes={"legal_entity": "bg-white"})

    def clean_code(self):
        if self.instance is not None:
            return self.instance.code
        code = self.cleaned_data["code"].strip().upper()
        if len(code) != 2 or not code.isalpha():
            raise forms.ValidationError(_("Enter a 2-letter ISO country code (e.g., CA)."))
        if Country.objects.filter(code__iexact=code).exists():
            raise forms.ValidationError(
                _("Country code '%(code)s' already exists."),
                params={"code": code},
            )
        return code

    def clean_name(self):
        return self.cleaned_data["name"].strip()


class GroupCreateForm(forms.Form):
    """Superuser-only form to create a new Django Group role template."""

    name = forms.CharField(
        label=_("Group Name"),
        max_length=150,
        required=True,
        widget=forms.TextInput(attrs={"placeholder": "e.g., Regional Auditor"}),
    )
    copy_from = forms.ModelChoiceField(
        label=_("Copy initial permissions from (optional)"),
        queryset=Group.objects.order_by("name"),
        required=False,
        empty_label=_("— Start with empty permissions —"),
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        _apply_input_classes(self, extra_classes={"copy_from": "bg-white"})

    def clean_name(self):
        name = self.cleaned_data["name"].strip()
        if Group.objects.filter(name__iexact=name).exists():
            raise forms.ValidationError(
                _("A group named '%(name)s' already exists."),
                params={"name": name},
            )
        return name


class _EntityScopedCatalogMasterForm(forms.Form):
    """Shared base form for ProductCategory and ProductPackaging master data."""

    model_cls = None
    entity_label = ""

    code = forms.CharField(label=_("Code"), max_length=50, required=True)
    name = forms.CharField(label=_("Name"), max_length=100, required=True)
    description = forms.CharField(
        label=_("Description"),
        required=False,
        widget=forms.Textarea(attrs={"rows": 3}),
    )
    legal_entities = forms.ModelMultipleChoiceField(
        label=_("Legal Entities"),
        queryset=LegalEntity.objects.order_by("name"),
        required=True,
        widget=forms.CheckboxSelectMultiple,
        error_messages={"required": _("Select at least one legal entity.")},
    )

    def __init__(self, *args, instance=None, entity_queryset=None, **kwargs):
        self.instance = instance
        super().__init__(*args, **kwargs)
        if entity_queryset is not None:
            self.fields["legal_entities"].queryset = entity_queryset
        _apply_input_classes(self)

    def clean_code(self):
        return _validate_unique_upper_code(
            self.model_cls, "code", self.cleaned_data["code"], self.instance, self.entity_label
        )

    def clean_name(self):
        return self.cleaned_data["name"].strip()


class ProductCategoryForm(_EntityScopedCatalogMasterForm):
    """Create or update a ProductCategory scoped to legal entities."""

    model_cls = ProductCategory
    entity_label = _("Product category")


class ProductPackagingForm(_EntityScopedCatalogMasterForm):
    """Create or update a ProductPackaging variant scoped to legal entities."""

    model_cls = ProductPackaging
    entity_label = _("Packaging variant")


class ProductForm(forms.Form):
    """Create or update a Product catalog entry and its visibility."""

    product_code = forms.CharField(
        label=_("Product Code"),
        max_length=50,
        required=True,
        widget=forms.TextInput(attrs={"placeholder": "e.g., CN-TV-001"}),
    )
    name = forms.CharField(
        label=_("Product Name"),
        max_length=255,
        required=True,
        widget=forms.TextInput(attrs={"placeholder": "e.g., Terra Vega"}),
    )
    category = forms.ModelChoiceField(
        label=_("Category"),
        queryset=ProductCategory.objects.order_by("name"),
        required=True,
        empty_label=_("Select category"),
    )
    legal_entities = forms.ModelMultipleChoiceField(
        label=_("Legal Entities"),
        queryset=LegalEntity.objects.order_by("name"),
        required=True,
        widget=forms.CheckboxSelectMultiple,
        error_messages={"required": _("Select at least one legal entity.")},
    )
    packaging = forms.ModelMultipleChoiceField(
        label=_("Packaging Variants"),
        queryset=ProductPackaging.objects.order_by("name"),
        required=False,
        widget=forms.CheckboxSelectMultiple,
    )
    short_description = forms.CharField(
        label=_("Short Description"),
        max_length=300,
        required=False,
        widget=forms.TextInput(attrs={"placeholder": "One-line catalog summary"}),
    )
    description = forms.CharField(
        label=_("Full Description"),
        required=False,
        widget=forms.Textarea(attrs={"rows": 4}),
    )
    usage_instructions = forms.CharField(
        label=_("Usage Instructions"),
        required=False,
        widget=forms.Textarea(attrs={"rows": 4}),
    )
    image = forms.ImageField(
        label=_("Product Image (.png, .jpg, .jpeg)"),
        required=False,
    )
    is_active = forms.BooleanField(
        label=_("Active (Published in Catalog)"),
        required=False,
        initial=True,
    )

    def __init__(
        self,
        *args,
        instance=None,
        entity_queryset=None,
        category_queryset=None,
        packaging_queryset=None,
        **kwargs,
    ):
        self.instance = instance
        super().__init__(*args, **kwargs)
        if entity_queryset is not None:
            self.fields["legal_entities"].queryset = entity_queryset
        if category_queryset is not None:
            self.fields["category"].queryset = category_queryset
        if packaging_queryset is not None:
            self.fields["packaging"].queryset = packaging_queryset
        _apply_input_classes(
            self,
            extra_classes={"category": "bg-white", "image": "bg-white"},
        )

    def clean_product_code(self):
        return _validate_unique_upper_code(
            Product,
            "product_code",
            self.cleaned_data["product_code"],
            self.instance,
            _("Product"),
        )

    def clean_name(self):
        return self.cleaned_data["name"].strip()


class DocumentTypeForm(forms.Form):
    """Create or update a DocumentType and its 4 dynamic metadata tag booleans."""

    code = forms.CharField(
        label=_("Code"),
        max_length=20,
        required=True,
        widget=forms.TextInput(attrs={"placeholder": "e.g., SDS"}),
    )
    name = forms.CharField(
        label=_("Document Type Name"),
        max_length=100,
        required=True,
        widget=forms.TextInput(attrs={"placeholder": "e.g., Safety Data Sheet (SDS)"}),
    )
    description = forms.CharField(
        label=_("Description"),
        required=False,
        widget=forms.Textarea(attrs={"rows": 3}),
    )
    has_batch_no = forms.BooleanField(label=_("Requires Batch No"), required=False)
    has_country = forms.BooleanField(label=_("Requires Country"), required=False)
    has_product = forms.BooleanField(label=_("Requires Product"), required=False)
    has_packaging = forms.BooleanField(label=_("Requires Packaging Variant"), required=False)

    def __init__(self, *args, instance=None, **kwargs):
        self.instance = instance
        super().__init__(*args, **kwargs)
        _apply_input_classes(self)

    def clean_code(self):
        return _validate_unique_upper_code(
            DocumentType, "code", self.cleaned_data["code"], self.instance, _("Document type")
        )

    def clean_name(self):
        return self.cleaned_data["name"].strip()







