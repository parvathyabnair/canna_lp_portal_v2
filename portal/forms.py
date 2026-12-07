from django import forms
from django.contrib.auth import authenticate
from django.contrib.auth.models import Group, Permission
from django.utils.translation import gettext_lazy as _

from .models import Country, User


_BASE_INPUT_CLASS = (
    "w-full min-h-11 rounded-lg border border-slate-300 px-3 py-2 text-sm "
    "text-slate-900 focus:border-[#00a09d] focus-visible:outline-2 "
    "focus-visible:outline-offset-2 focus-visible:outline-[#016b67]"
)


def _apply_input_classes(form, extra_classes=None):
    """Apply consistent Tailwind classes and ARIA error attributes to form widgets."""
    extra_classes = extra_classes or {}
    for name, field in form.fields.items():
        extra = extra_classes.get(name, "")
        existing = field.widget.attrs.get("class", "")
        field.widget.attrs["class"] = f"{_BASE_INPUT_CLASS} {extra} {existing}".strip()
        if form.is_bound and form.errors.get(name):
            field.widget.attrs["aria-invalid"] = "true"
            field.widget.attrs["aria-describedby"] = f"id_{name}_error"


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




