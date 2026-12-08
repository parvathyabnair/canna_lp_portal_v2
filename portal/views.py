import io
import mimetypes
import zipfile
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlencode

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import (
    login as auth_login,
    logout as auth_logout,
    update_session_auth_hash,
)
from django.contrib.auth.decorators import login_required, permission_required
from django.contrib.auth.models import Group, Permission
from django.core.exceptions import PermissionDenied
from django.core.mail import send_mail
from django.db.models import Count, ProtectedError, Q
from django.http import FileResponse, Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.encoding import force_bytes, force_str
from django.utils.http import (
    url_has_allowed_host_and_scheme,
    urlsafe_base64_decode,
    urlsafe_base64_encode,
)
from django.views.decorators.http import require_POST

from .forms import (
    CountryForm,
    CreateUserForm,
    CustomerPasswordChangeForm,
    CustomerRegistrationForm,
    GroupCreateForm,
    InviteUserForm,
    LegalEntityForm,
    LoginForm,
    ProfileUpdateForm,
)
from .models import (
    Batch,
    BatchUploadQueue,
    Country,
    Document,
    DocumentType,
    LegalEntity,
    Product,
    ProductCategory,
    User,
)
from .tokens import invitation_token_generator


_DEFAULT_CUSTOMER_PERM_CODENAMES = (
    "view_product",
    "view_document",
    "view_batch",
    "view_productcategory",
    "view_productpackaging",
)


def _is_global_scope(user):
    """True if user can view and switch across all legal entities."""
    return user.is_superuser or user.has_perm("portal.view_all_entities")


def _can_view_products(user):
    return user.is_superuser or user.has_perm("portal.view_product")


def _can_view_documents(user):
    return user.is_superuser or user.has_perm("portal.view_document")


def _can_view_batches(user):
    return user.is_superuser or user.has_perm("portal.view_batch")


def _scoped_products_queryset(user, is_global, selected_entity_id):
    """Return active products visible to the user based on assigned countries/entities."""
    qs = (
        Product.objects.filter(is_active=True)
        .select_related("category")
        .prefetch_related("legal_entities", "packaging")
        .order_by("name")
    )
    if is_global:
        if selected_entity_id != "all":
            qs = qs.filter(legal_entities__pk=selected_entity_id)
        return qs.distinct()

    entity_ids = list(user.legal_entities.values_list("pk", flat=True))
    if not entity_ids:
        return Product.objects.none()
    return qs.filter(legal_entities__pk__in=entity_ids).distinct()


def _scoped_published_documents_queryset(user, is_global, selected_entity_id):
    """Return published regulatory documents visible within the user's country/entity scope."""
    qs = (
        Document.objects.filter(status=Document.Status.PUBLISHED)
        .select_related(
            "product",
            "product__category",
            "package",
            "country",
            "country__legal_entity",
            "doc_type",
        )
        .order_by("doc_type__name", "title")
    )
    if is_global:
        if selected_entity_id != "all":
            qs = qs.filter(
                Q(country__legal_entity_id=selected_entity_id)
                | Q(country__isnull=True, product__legal_entities__pk=selected_entity_id)
            )
        return qs.distinct()

    country_codes = list(user.countries.values_list("code", flat=True))
    entity_ids = list(user.legal_entities.values_list("pk", flat=True))
    if not country_codes and not entity_ids:
        return Document.objects.none()
    return qs.filter(
        Q(country__code__in=country_codes)
        | Q(country__isnull=True, product__legal_entities__pk__in=entity_ids)
    ).distinct()


def _serve_file_response(file_field, as_attachment=False):
    """Stream a FileField securely as inline preview or file download."""
    if not file_field or not file_field.name:
        raise Http404("File not found.")
    if not file_field.storage.exists(file_field.name):
        raise Http404("File does not exist on storage.")
    content_type, _ = mimetypes.guess_type(file_field.name)
    return FileResponse(
        file_field.open("rb"),
        as_attachment=as_attachment,
        filename=Path(file_field.name).name,
        content_type=content_type or "application/pdf",
    )


def _user_display_role(user):
    """Return display label from assigned Group template, or fallback label."""
    group = user.groups.first()
    if group:
        return group.name
    return "Superuser" if user.is_superuser else "Custom Permissions"


def _assignable_permissions_queryset(user):
    """
    Return portal permissions this user is allowed to grant.
    Non-superusers can only assign permissions they already hold (prevents escalation).
    """
    base = (
        Permission.objects.filter(content_type__app_label="portal")
        .select_related("content_type")
        .order_by("content_type__model", "codename")
    )
    if user.is_superuser:
        return base
    return user.user_permissions.filter(content_type__app_label="portal").select_related(
        "content_type"
    ).order_by("content_type__model", "codename")


def _assignable_groups_queryset(user, assignable_perms):
    """
    Return Group templates this user is allowed to select.
    Non-superusers can only pick templates whose portal permissions are a subset of theirs.
    """
    all_groups = Group.objects.prefetch_related("permissions__content_type").order_by("name")
    if user.is_superuser:
        return all_groups

    allowed_ids = set(assignable_perms.values_list("pk", flat=True))
    permitted_group_ids = []
    for g in all_groups:
        group_portal_perm_ids = {
            p.pk for p in g.permissions.all() if p.content_type.app_label == "portal"
        }
        if group_portal_perm_ids.issubset(allowed_ids):
            permitted_group_ids.append(g.pk)
    return Group.objects.filter(pk__in=permitted_group_ids).order_by("name")


def _grouped_permissions(perms_qs):
    """Group Permission objects by model verbose name for clean UI checklists."""
    grouped = defaultdict(list)
    for perm in perms_qs:
        model_cls = perm.content_type.model_class()
        label = (
            str(model_cls._meta.verbose_name_plural).title()
            if model_cls
            else perm.content_type.name.title()
        )
        grouped[label].append(perm)
    return list(grouped.items())


def _group_perm_map(groups_qs, allowed_perm_ids):
    """Map group ID strings to lists of assignable portal permission IDs."""
    return {
        str(g.pk): [p.pk for p in g.permissions.all() if p.pk in allowed_perm_ids]
        for g in groups_qs
    }


def _shell_context(request, active_section):
    """Shared sidebar & topbar context for authenticated portal pages."""
    user = request.user
    is_global = _is_global_scope(user)
    role_label = _user_display_role(user)
    display_name = user.get_full_name() or role_label
    role_greeting = f"Welcome back, {display_name}"

    legal_entities = LegalEntity.objects.all()
    selected_entity_id = request.GET.get("entity", "all")
    if selected_entity_id != "all" and not legal_entities.filter(pk=selected_entity_id).exists():
        selected_entity_id = "all"

    initials = (
        f"{user.first_name[:1]}{user.last_name[:1]}".upper()
        or user.email[:1].upper()
        or "U"
    )
    return {
        "active_section": active_section,
        "role_label": role_label,
        "role_greeting": role_greeting,
        "is_global": is_global,
        "initials": initials,
        "legal_entities": legal_entities,
        "selected_entity_id": selected_entity_id,
        "user_countries": user.countries.all(),
        "user_entities": user.legal_entities.all(),
        "can_view_products": _can_view_products(user),
        "can_view_documents": _can_view_documents(user),
        "can_view_batches": _can_view_batches(user),
    }


def _send_invitation_email(request, invited_user):
    """Generate a single-use invitation link and email it to the invited user."""
    uidb64 = urlsafe_base64_encode(force_bytes(invited_user.pk))
    token = invitation_token_generator.make_token(invited_user)
    invite_path = reverse("accept_invite", kwargs={"uidb64": uidb64, "token": token})
    invite_url = request.build_absolute_uri(invite_path)

    subject = "You are invited to CANNA LP Portal"
    message = (
        f"Hello,\n\n"
        f"You have been invited to join the CANNA LP Portal.\n"
        f"Complete your account setup using the link below:\n\n"
        f"{invite_url}\n\n"
        f"If you did not expect this invitation, please ignore this email."
    )
    send_mail(
        subject=subject,
        message=message,
        from_email=getattr(settings, "DEFAULT_FROM_EMAIL", "noreply@canna.com"),
        recipient_list=[invited_user.email],
        fail_silently=True,
    )
    return invite_url


def _scoped_users_queryset(request, is_global, selected_entity_id):
    """Return User queryset scoped to the current user's entity/country visibility."""
    qs = User.objects.prefetch_related(
        "countries", "legal_entities", "groups", "user_permissions"
    ).order_by("-created_at")
    if is_global and selected_entity_id != "all":
        qs = qs.filter(legal_entities__pk=selected_entity_id).distinct()
    elif not is_global:
        user_entity_ids = list(request.user.legal_entities.values_list("pk", flat=True))
        user_country_codes = list(request.user.countries.values_list("code", flat=True))
        qs = qs.filter(
            Q(legal_entities__pk__in=user_entity_ids)
            | Q(countries__code__in=user_country_codes)
            | Q(created_by=request.user)
        ).distinct()
    return qs


def _assignable_countries_queryset(request, is_global):
    """Return countries the current user is permitted to assign."""
    qs = Country.objects.select_related("legal_entity").order_by("name")
    if not is_global:
        qs = qs.filter(pk__in=request.user.countries.values_list("pk", flat=True))
    return qs


def _build_users_context(
    request,
    status_tab="pending_approval",
    invite_form=None,
    create_form=None,
    open_modal="",
):
    """Build template context for the Users & Approvals page."""
    ctx = _shell_context(request, "users")
    is_global = ctx["is_global"]
    selected_entity_id = ctx["selected_entity_id"]
    search_query = request.GET.get("q", "").strip()

    all_scoped_users = list(_scoped_users_queryset(request, is_global, selected_entity_id))
    if search_query:
        q_lower = search_query.lower()
        all_scoped_users = [
            u
            for u in all_scoped_users
            if q_lower in u.email.lower()
            or q_lower in u.first_name.lower()
            or q_lower in u.last_name.lower()
            or q_lower in u.company_name.lower()
        ]

    counts = {
        "pending_approval": 0,
        "invited": 0,
        "active": 0,
        "inactive": 0,
        "rejected": 0,
        "all": len(all_scoped_users),
    }
    for u in all_scoped_users:
        u.display_role = _user_display_role(u)
        u.is_invited = u.status == User.Status.PENDING_APPROVAL and not u.has_usable_password()
        u.perm_ids_csv = ",".join(str(p.pk) for p in u.user_permissions.all())
        if u.is_invited:
            counts["invited"] += 1
        elif u.status == User.Status.PENDING_APPROVAL:
            counts["pending_approval"] += 1
        elif u.status == User.Status.ACTIVE:
            counts["active"] += 1
        elif u.status == User.Status.INACTIVE:
            counts["inactive"] += 1
        elif u.status == User.Status.REJECTED:
            counts["rejected"] += 1

    if status_tab == "invited":
        filtered_users = [u for u in all_scoped_users if u.is_invited]
    elif status_tab == "pending_approval":
        filtered_users = [
            u
            for u in all_scoped_users
            if u.status == User.Status.PENDING_APPROVAL and not u.is_invited
        ]
    elif status_tab in ("active", "inactive", "rejected"):
        filtered_users = [u for u in all_scoped_users if u.status == status_tab]
    else:
        status_tab = "all"
        filtered_users = all_scoped_users

    assignable_countries = _assignable_countries_queryset(request, is_global)
    assignable_perms = _assignable_permissions_queryset(request.user)
    assignable_groups = _assignable_groups_queryset(request.user, assignable_perms)
    allowed_perm_ids = set(assignable_perms.values_list("pk", flat=True))

    if invite_form is None:
        invite_form = InviteUserForm()
    invite_form.fields["country"].queryset = assignable_countries

    if create_form is None:
        create_form = CreateUserForm(
            role_queryset=assignable_groups,
            perm_queryset=assignable_perms,
        )
    create_form.fields["countries"].queryset = assignable_countries

    tabs = [
        {"id": "pending_approval", "label": "Pending approval", "count": counts["pending_approval"]},
        {"id": "invited", "label": "User action needed", "count": counts["invited"]},
        {"id": "active", "label": "Active", "count": counts["active"]},
        {"id": "inactive", "label": "Deactivated", "count": counts["inactive"]},
        {"id": "rejected", "label": "Rejected", "count": counts["rejected"]},
        {"id": "all", "label": "All", "count": counts["all"]},
    ]

    last_invite = request.session.pop("last_invite_link", None)
    ctx.update(
        {
            "status_tab": status_tab,
            "tabs": tabs,
            "users_list": filtered_users,
            "assignable_countries": assignable_countries,
            "role_groups": assignable_groups,
            "grouped_permissions": _grouped_permissions(assignable_perms),
            "group_perm_map": _group_perm_map(assignable_groups, allowed_perm_ids),
            "invite_form": invite_form,
            "create_form": create_form,
            "open_modal": open_modal,
            "last_invite": last_invite,
            "search_query": search_query,
        }
    )
    return ctx


def _users_redirect(status_tab="pending_approval", entity="all"):
    params = {"status": status_tab}
    if entity and entity != "all":
        params["entity"] = entity
    return redirect(f"{reverse('users')}?{urlencode(params)}")


def login_view(request):
    """Render and process email/password login."""
    if request.user.is_authenticated:
        return redirect(settings.LOGIN_REDIRECT_URL)

    next_url = request.POST.get("next") or request.GET.get("next") or ""
    form = LoginForm(request, data=request.POST or None)

    if request.method == "POST" and form.is_valid():
        auth_login(request, form.get_user())
        if next_url and url_has_allowed_host_and_scheme(
            next_url, allowed_hosts={request.get_host()}, require_https=request.is_secure()
        ):
            return redirect(next_url)
        return redirect(settings.LOGIN_REDIRECT_URL)

    return render(
        request,
        "portal/login.html",
        {"form": form, "next": next_url},
    )


def _resolve_invited_user(uidb64, token):
    """Validate an invitation uid/token pair and return the pending User or None."""
    if not uidb64 or not token:
        return None
    try:
        uid = force_str(urlsafe_base64_decode(uidb64))
        invited_user = User.objects.get(pk=uid)
    except (TypeError, ValueError, OverflowError, User.DoesNotExist):
        return None

    if (
        invited_user.has_usable_password()
        or not invitation_token_generator.check_token(invited_user, token)
    ):
        return None
    return invited_user


def _render_customer_registration(request, invited_user=None, invalid_link=False):
    """Shared handler for invited customer onboarding and LP sign-up requests."""
    if request.user.is_authenticated:
        return redirect(settings.LOGIN_REDIRECT_URL)

    if invalid_link:
        return render(
            request,
            "portal/signup.html",
            {"invalid_link": True, "submitted": False},
        )

    if invited_user is not None:
        first_country = invited_user.countries.first()
        initial = {
            "first_name": invited_user.first_name,
            "last_name": invited_user.last_name,
            "email": invited_user.email,
            "phone": invited_user.phone,
            "country": first_country.pk if first_country else "",
        }
    else:
        initial = {}
        if email := request.GET.get("email"):
            initial["email"] = email

    form = CustomerRegistrationForm(
        request.POST or None,
        initial=initial,
        invited_user=invited_user,
    )

    if request.method == "POST" and form.is_valid():
        created_user = form.save()
        return render(
            request,
            "portal/signup.html",
            {
                "form": CustomerRegistrationForm(),
                "submitted": True,
                "invalid_link": False,
                "created_user": created_user,
                "invited_user": invited_user,
            },
        )

    return render(
        request,
        "portal/signup.html",
        {
            "form": form,
            "submitted": False,
            "invalid_link": False,
            "invited_user": invited_user,
        },
    )


def signup_view(request):
    """Render and process customer registration (with optional invite query token)."""
    uidb64 = request.GET.get("uid", "")
    token = request.GET.get("token", "")
    if uidb64 or token:
        invited_user = _resolve_invited_user(uidb64, token)
        return _render_customer_registration(
            request,
            invited_user=invited_user,
            invalid_link=invited_user is None,
        )
    return _render_customer_registration(request)


def accept_invite_view(request, uidb64, token):
    """Invited customer registration page opened from the invitation email link."""
    invited_user = _resolve_invited_user(uidb64, token)
    return _render_customer_registration(
        request,
        invited_user=invited_user,
        invalid_link=invited_user is None,
    )


@require_POST
def logout_view(request):
    """Log out the current user and redirect to login."""
    auth_logout(request)
    return redirect(settings.LOGOUT_REDIRECT_URL)


@login_required
def dashboard_view(request):
    """Render the operational compliance dashboard using permission-based RBAC."""
    user = request.user
    ctx = _shell_context(request, "dashboard")
    is_global = ctx["is_global"]
    selected_entity_id = ctx["selected_entity_id"]
    search_query = request.GET.get("q", "").strip()

    can_review_approvals = user.has_perm("portal.approve_user")
    can_view_activity = user.has_perm("portal.view_activity_log")
    can_view_batch_queue = user.has_perm("portal.view_batchuploadqueue")

    user_entity_ids = list(user.legal_entities.values_list("pk", flat=True))
    user_country_codes = list(user.countries.values_list("code", flat=True))

    # Pending LP Approvals
    pending_approvals = User.objects.none()
    if can_review_approvals:
        pending_qs = (
            User.objects.filter(status=User.Status.PENDING_APPROVAL)
            .prefetch_related("countries", "legal_entities")
            .order_by("-created_at")
        )
        if is_global and selected_entity_id != "all":
            pending_qs = pending_qs.filter(legal_entities__pk=selected_entity_id)
        elif not is_global:
            pending_qs = pending_qs.filter(
                Q(legal_entities__pk__in=user_entity_ids)
                | Q(countries__code__in=user_country_codes)
            )
        if search_query:
            pending_qs = pending_qs.filter(
                Q(email__icontains=search_query)
                | Q(company_name__icontains=search_query)
                | Q(first_name__icontains=search_query)
                | Q(last_name__icontains=search_query)
            )
        pending_approvals = pending_qs.distinct()[:10]

    # Unpublished / Pending Review Documents count (only if user can view documents)
    unpublished_docs_count = 0
    if user.has_perm("portal.view_document"):
        docs_qs = Document.objects.exclude(status=Document.Status.PUBLISHED)
        if is_global and selected_entity_id != "all":
            docs_qs = docs_qs.filter(
                Q(country__legal_entity_id=selected_entity_id)
                | Q(product__legal_entities__pk=selected_entity_id)
            ).distinct()
        elif not is_global:
            if user.has_perm("portal.change_document") or user.has_perm("portal.publish_document"):
                docs_qs = docs_qs.filter(
                    Q(country__code__in=user_country_codes)
                    | Q(product__legal_entities__pk__in=user_entity_ids)
                ).distinct()
            else:
                docs_qs = docs_qs.filter(created_by=user)
        unpublished_docs_count = docs_qs.count()

    # Recent Batch Upload Queue
    recent_batch_queue = BatchUploadQueue.objects.none()
    if can_view_batch_queue:
        queue_qs = BatchUploadQueue.objects.select_related(
            "matched_product", "doc_type", "matched_batch"
        ).order_by("-created_at")
        if is_global and selected_entity_id != "all":
            queue_qs = queue_qs.filter(
                matched_product__legal_entities__pk=selected_entity_id
            ).distinct()
        elif not is_global:
            queue_qs = queue_qs.filter(
                Q(matched_product__legal_entities__pk__in=user_entity_ids)
                | Q(created_by=user)
            ).distinct()
        if search_query:
            queue_qs = queue_qs.filter(
                Q(filename__icontains=search_query)
                | Q(extracted_batch_number__icontains=search_query)
                | Q(matched_product__name__icontains=search_query)
            )
        recent_batch_queue = queue_qs[:8]

    # Recent Activity derived from AuditModel timestamps across core tables
    recent_activity = []
    if can_view_activity:
        act_docs = Document.objects.select_related(
            "doc_type", "updated_by", "created_by"
        ).order_by("-updated_at")
        act_batches = Batch.objects.select_related(
            "product", "updated_by", "created_by"
        ).order_by("-updated_at")
        act_users = User.objects.select_related("updated_by", "created_by").order_by(
            "-updated_at"
        )

        if is_global and selected_entity_id != "all":
            act_docs = act_docs.filter(
                Q(country__legal_entity_id=selected_entity_id)
                | Q(product__legal_entities__pk=selected_entity_id)
            ).distinct()
            act_batches = act_batches.filter(
                product__legal_entities__pk=selected_entity_id
            ).distinct()
            act_users = act_users.filter(legal_entities__pk=selected_entity_id).distinct()
        elif not is_global:
            act_docs = act_docs.filter(
                Q(country__code__in=user_country_codes)
                | Q(product__legal_entities__pk__in=user_entity_ids)
            ).distinct()
            act_batches = act_batches.filter(
                product__legal_entities__pk__in=user_entity_ids
            ).distinct()
            act_users = act_users.filter(
                Q(legal_entities__pk__in=user_entity_ids)
                | Q(countries__code__in=user_country_codes)
            ).distinct()

        events = []
        for doc in act_docs[:5]:
            actor = doc.updated_by or doc.created_by
            events.append({
                "details": f"Document '{doc.title}' ({doc.doc_type_id}) — {doc.get_status_display()}",
                "user_name": actor.get_full_name() or actor.email if actor else "System",
                "timestamp": doc.updated_at,
            })
        for batch in act_batches[:5]:
            actor = batch.updated_by or batch.created_by
            events.append({
                "details": f"Batch {batch.batch_number} ({batch.product.name}) — {batch.get_status_display()}",
                "user_name": actor.get_full_name() or actor.email if actor else "System",
                "timestamp": batch.updated_at,
            })
        for u in act_users[:5]:
            actor = u.updated_by or u.created_by or u
            events.append({
                "details": f"Account {u.email} — {u.get_status_display()}",
                "user_name": actor.get_full_name() or actor.email,
                "timestamp": u.updated_at,
            })
        events.sort(key=lambda item: item["timestamp"], reverse=True)
        recent_activity = events[:8]

    can_view_products = ctx["can_view_products"]
    can_view_documents = ctx["can_view_documents"]
    can_view_batches = ctx["can_view_batches"]

    customer_products_count = 0
    customer_documents_count = 0
    recent_published_docs = Document.objects.none()

    if can_view_products:
        customer_products_count = _scoped_products_queryset(
            user, is_global, selected_entity_id
        ).count()
    if can_view_documents:
        scoped_docs = _scoped_published_documents_queryset(
            user, is_global, selected_entity_id
        ).order_by("-published_at", "-created_at")
        customer_documents_count = scoped_docs.count()
        recent_published_docs = scoped_docs[:6]

    ctx.update(
        {
            "can_review_approvals": can_review_approvals,
            "can_view_activity": can_view_activity,
            "can_view_batch_queue": can_view_batch_queue,
            "pending_approvals": pending_approvals,
            "unpublished_docs_count": unpublished_docs_count,
            "recent_batch_queue": recent_batch_queue,
            "recent_activity": recent_activity,
            "customer_products_count": customer_products_count,
            "customer_documents_count": customer_documents_count,
            "recent_published_docs": recent_published_docs,
            "show_customer_overview": not (
                can_review_approvals or can_view_activity or can_view_batch_queue
            )
            and (can_view_products or can_view_documents or can_view_batches),
        }
    )
    return render(request, "portal/dashboard.html", ctx)


home_view = dashboard_view


@login_required
@permission_required("portal.view_user", raise_exception=True)
def users_view(request):
    """Render Users & Approvals management page."""
    status_tab = request.GET.get("status", "pending_approval")
    return render(
        request,
        "portal/users.html",
        _build_users_context(request, status_tab=status_tab),
    )


@login_required
@require_POST
@permission_required("portal.invite_user", raise_exception=True)
def invite_user_view(request):
    """Invite an LP user via email only mandatory; sends onboarding link."""
    is_global = _is_global_scope(request.user)
    form = InviteUserForm(request.POST)
    form.fields["country"].queryset = _assignable_countries_queryset(request, is_global)

    if not form.is_valid():
        return render(
            request,
            "portal/users.html",
            _build_users_context(
                request,
                status_tab=request.POST.get("status_tab", "pending_approval"),
                invite_form=form,
                open_modal="invite",
            ),
        )

    invited_user = User(
        email=form.cleaned_data["email"],
        first_name=form.cleaned_data.get("first_name", "").strip(),
        last_name=form.cleaned_data.get("last_name", "").strip(),
        phone=form.cleaned_data.get("phone", "").strip(),
        status=User.Status.PENDING_APPROVAL,
        is_active=True,
        is_staff=False,
        is_superuser=False,
        created_by=request.user,
        updated_by=request.user,
    )
    invited_user.set_unusable_password()
    invited_user.save()

    country = form.cleaned_data.get("country")
    if country:
        invited_user.countries.set([country])

    invite_url = _send_invitation_email(request, invited_user)
    request.session["last_invite_link"] = {
        "email": invited_user.email,
        "url": invite_url,
    }
    messages.success(request, f"Invitation sent to {invited_user.email}.")
    return _users_redirect("invited", request.POST.get("entity", "all"))


@login_required
@require_POST
@permission_required("portal.add_user", raise_exception=True)
def create_user_view(request):
    """Create a user directly with Group template (optional) and per-user permissions."""
    is_global = _is_global_scope(request.user)
    assignable_perms = _assignable_permissions_queryset(request.user)
    assignable_groups = _assignable_groups_queryset(request.user, assignable_perms)

    form = CreateUserForm(
        request.POST,
        role_queryset=assignable_groups,
        perm_queryset=assignable_perms,
    )
    form.fields["countries"].queryset = _assignable_countries_queryset(request, is_global)

    if not form.is_valid():
        return render(
            request,
            "portal/users.html",
            _build_users_context(
                request,
                status_tab=request.POST.get("status_tab", "pending_approval"),
                create_form=form,
                open_modal="create",
            ),
        )

    group = form.cleaned_data.get("role")
    new_user = User.objects.create_user(
        email=form.cleaned_data["email"],
        password=form.cleaned_data["password"],
        first_name=form.cleaned_data.get("first_name", "").strip(),
        last_name=form.cleaned_data.get("last_name", "").strip(),
        phone=form.cleaned_data.get("phone", "").strip(),
        status=User.Status.ACTIVE,
        is_active=True,
        is_staff=False,
        is_superuser=False,
        created_by=request.user,
        updated_by=request.user,
        approved_by=request.user,
        approved_at=timezone.now(),
    )
    if group:
        new_user.groups.add(group)

    selected_perms = form.cleaned_data.get("permissions")
    if selected_perms:
        new_user.user_permissions.set(selected_perms)

    countries = form.cleaned_data.get("countries")
    if countries:
        new_user.countries.set(countries)

    messages.success(request, f"Created user {new_user.email}.")
    return _users_redirect("active", request.POST.get("entity", "all"))


@login_required
@require_POST
@permission_required("portal.change_user", raise_exception=True)
def user_edit_view(request, user_id):
    """Update a user's contact details, Group label, individual permissions, and countries."""
    is_global = _is_global_scope(request.user)
    scoped = _scoped_users_queryset(request, is_global, "all")
    target = get_object_or_404(scoped, pk=user_id)

    target.first_name = request.POST.get("first_name", "").strip()
    target.last_name = request.POST.get("last_name", "").strip()
    target.phone = request.POST.get("phone", "").strip()
    target.updated_by = request.user
    target.save()

    can_edit_target_perms = request.user.is_superuser or target.pk != request.user.pk
    if can_edit_target_perms:
        assignable_perms = _assignable_permissions_queryset(request.user)
        assignable_groups = _assignable_groups_queryset(request.user, assignable_perms)

        role_id = request.POST.get("role", "").strip()
        if role_id:
            group = assignable_groups.filter(pk=role_id).first()
            if group:
                target.groups.set([group])
        elif "role" in request.POST:
            target.groups.clear()

        if "permissions_submitted" in request.POST:
            selected_perm_ids = request.POST.getlist("permissions")
            allowed_selected_perms = assignable_perms.filter(pk__in=selected_perm_ids)
            if request.user.is_superuser:
                target.user_permissions.set(allowed_selected_perms)
            else:
                # Preserve any portal permissions the target already held that the editor lacks
                non_manageable_perms = target.user_permissions.exclude(
                    pk__in=assignable_perms.values_list("pk", flat=True)
                )
                target.user_permissions.set(
                    list(allowed_selected_perms) + list(non_manageable_perms)
                )

    selected_codes = request.POST.getlist("countries")
    allowed_countries = _assignable_countries_queryset(request, is_global).filter(
        pk__in=selected_codes
    )
    target.countries.set(allowed_countries)

    messages.success(request, f"Updated {target.email}.")
    return _users_redirect(
        request.POST.get("status_tab", "pending_approval"),
        request.POST.get("entity", "all"),
    )


@login_required
@require_POST
@permission_required("portal.approve_user", raise_exception=True)
def user_approve_view(request, user_id):
    """Approve and activate a pending user."""
    is_global = _is_global_scope(request.user)
    target = get_object_or_404(_scoped_users_queryset(request, is_global, "all"), pk=user_id)
    target.status = User.Status.ACTIVE
    target.is_active = True
    target.approved_by = request.user
    target.approved_at = timezone.now()
    target.updated_by = request.user
    target.save()

    if not target.user_permissions.exists():
        default_perms = Permission.objects.filter(
            content_type__app_label="portal",
            codename__in=_DEFAULT_CUSTOMER_PERM_CODENAMES,
        )
        target.user_permissions.add(*default_perms)

    messages.success(request, f"Approved and activated {target.email}.")
    return _users_redirect(
        request.POST.get("status_tab", "pending_approval"),
        request.POST.get("entity", "all"),
    )


@login_required
@require_POST
@permission_required("portal.approve_user", raise_exception=True)
def user_reject_view(request, user_id):
    """Reject a pending user with an optional reason."""
    is_global = _is_global_scope(request.user)
    target = get_object_or_404(_scoped_users_queryset(request, is_global, "all"), pk=user_id)
    target.status = User.Status.REJECTED
    target.rejection_reason = request.POST.get("rejection_reason", "").strip()
    target.rejected_by = request.user
    target.rejected_at = timezone.now()
    target.updated_by = request.user
    target.save()
    messages.success(request, f"Rejected {target.email}.")
    return _users_redirect(
        request.POST.get("status_tab", "pending_approval"),
        request.POST.get("entity", "all"),
    )


@login_required
@require_POST
@permission_required("portal.change_user", raise_exception=True)
def user_toggle_status_view(request, user_id):
    """Activate or deactivate a user account."""
    is_global = _is_global_scope(request.user)
    target = get_object_or_404(_scoped_users_queryset(request, is_global, "all"), pk=user_id)
    if target.pk == request.user.pk:
        messages.error(request, "You cannot deactivate your own account.")
    elif target.status == User.Status.ACTIVE:
        target.status = User.Status.INACTIVE
        target.is_active = False
        target.updated_by = request.user
        target.save()
        messages.success(request, f"Deactivated {target.email}.")
    else:
        target.status = User.Status.ACTIVE
        target.is_active = True
        target.updated_by = request.user
        target.save()
        messages.success(request, f"Activated {target.email}.")
    return _users_redirect(
        request.POST.get("status_tab", "active"),
        request.POST.get("entity", "all"),
    )


@login_required
@require_POST
@permission_required("portal.invite_user", raise_exception=True)
def user_resend_invite_view(request, user_id):
    """Resend an invitation email for a user who has not completed setup."""
    is_global = _is_global_scope(request.user)
    target = get_object_or_404(_scoped_users_queryset(request, is_global, "all"), pk=user_id)
    if target.has_usable_password():
        messages.error(request, f"{target.email} has already completed registration.")
    else:
        invite_url = _send_invitation_email(request, target)
        request.session["last_invite_link"] = {
            "email": target.email,
            "url": invite_url,
        }
        messages.success(request, f"Re-sent invitation to {target.email}.")
    return _users_redirect("invited", request.POST.get("entity", "all"))


@login_required
def products_view(request):
    """Read-only Products Catalog scoped to the customer's assigned countries/entities."""
    if not _can_view_products(request.user):
        raise PermissionDenied

    ctx = _shell_context(request, "products")
    base_products = _scoped_products_queryset(
        request.user, ctx["is_global"], ctx["selected_entity_id"]
    )

    search_query = request.GET.get("q", "").strip()
    selected_category = request.GET.get("category", "").strip()

    category_rows = (
        ProductCategory.objects.filter(products__in=base_products)
        .annotate(product_count=Count("products", filter=Q(products__in=base_products), distinct=True))
        .order_by("name")
    )

    products_qs = base_products
    if selected_category:
        products_qs = products_qs.filter(category__code=selected_category)
    if search_query:
        products_qs = products_qs.filter(
            Q(name__icontains=search_query)
            | Q(product_code__icontains=search_query)
            | Q(short_description__icontains=search_query)
            | Q(description__icontains=search_query)
        )

    ctx.update(
        {
            "products": products_qs,
            "total_products_count": base_products.count(),
            "categories": category_rows,
            "selected_category": selected_category,
            "search_query": search_query,
        }
    )
    return render(request, "portal/products.html", ctx)


@login_required
def product_detail_view(request, product_id):
    """Product detail view showing instructions, packaging sizes, and published docs."""
    if not _can_view_products(request.user):
        raise PermissionDenied

    ctx = _shell_context(request, "products")
    scoped_products = _scoped_products_queryset(
        request.user, ctx["is_global"], ctx["selected_entity_id"]
    )
    product = get_object_or_404(scoped_products, pk=product_id)

    linked_docs = Document.objects.none()
    if ctx["can_view_documents"]:
        scoped_docs = _scoped_published_documents_queryset(
            request.user, ctx["is_global"], ctx["selected_entity_id"]
        )
        packaging_ids = list(product.packaging.values_list("pk", flat=True))
        linked_docs = scoped_docs.filter(
            Q(product=product) | Q(product__isnull=True, package_id__in=packaging_ids)
        ).distinct()

    ctx.update(
        {
            "product": product,
            "packaging_variants": product.packaging.all().order_by("name"),
            "product_entities": product.legal_entities.all().order_by("name"),
            "linked_documents": linked_docs,
        }
    )
    return render(request, "portal/product_detail.html", ctx)


@login_required
def documents_view(request):
    """Published Regulatory Documents Library scoped to the user's assigned countries."""
    if not _can_view_documents(request.user):
        raise PermissionDenied

    ctx = _shell_context(request, "documents")
    docs_qs = _scoped_published_documents_queryset(
        request.user, ctx["is_global"], ctx["selected_entity_id"]
    )

    search_query = request.GET.get("q", "").strip()
    selected_country = request.GET.get("country", "").strip()
    selected_doc_type = request.GET.get("doc_type", "").strip()
    selected_category = request.GET.get("category", "").strip()

    if selected_country:
        docs_qs = docs_qs.filter(country__code=selected_country)
    if selected_doc_type:
        docs_qs = docs_qs.filter(doc_type__code=selected_doc_type)
    if selected_category:
        docs_qs = docs_qs.filter(product__category__code=selected_category)
    if search_query:
        docs_qs = docs_qs.filter(
            Q(title__icontains=search_query)
            | Q(file__icontains=search_query)
            | Q(product__name__icontains=search_query)
            | Q(product__product_code__icontains=search_query)
            | Q(doc_type__name__icontains=search_query)
            | Q(doc_type__code__icontains=search_query)
        )

    if ctx["is_global"]:
        available_countries = Country.objects.order_by("name")
        if ctx["selected_entity_id"] != "all":
            available_countries = available_countries.filter(
                legal_entity_id=ctx["selected_entity_id"]
            )
    else:
        available_countries = request.user.countries.order_by("name")

    available_doc_types = DocumentType.objects.order_by("name")
    available_categories = ProductCategory.objects.filter(
        products__in=_scoped_products_queryset(
            request.user, ctx["is_global"], ctx["selected_entity_id"]
        )
    ).distinct().order_by("name")

    ctx.update(
        {
            "documents": docs_qs,
            "available_countries": available_countries,
            "available_doc_types": available_doc_types,
            "available_categories": available_categories,
            "selected_country": selected_country,
            "selected_doc_type": selected_doc_type,
            "selected_category": selected_category,
            "search_query": search_query,
        }
    )
    return render(request, "portal/documents.html", ctx)


@login_required
def document_file_view(request, doc_id, download=False):
    """Serve a published document PDF inline or as download within user scope."""
    if not _can_view_documents(request.user):
        raise PermissionDenied

    is_global = _is_global_scope(request.user)
    scoped_docs = _scoped_published_documents_queryset(request.user, is_global, "all")
    document = get_object_or_404(scoped_docs, pk=doc_id)
    return _serve_file_response(document.file, as_attachment=download)


@login_required
def documents_zip_view(request):
    """Bundle selected (or product-linked) published documents into a ZIP download."""
    if not _can_view_documents(request.user):
        raise PermissionDenied

    is_global = _is_global_scope(request.user)
    scoped_docs = _scoped_published_documents_queryset(request.user, is_global, "all")

    doc_ids = request.POST.getlist("doc_ids") if request.method == "POST" else []
    product_id = request.POST.get("product_id") or request.GET.get("product_id")

    if doc_ids:
        docs = list(scoped_docs.filter(pk__in=doc_ids))
        zip_name = "canna_selected_documents.zip"
    elif product_id:
        scoped_products = _scoped_products_queryset(request.user, is_global, "all")
        product = get_object_or_404(scoped_products, pk=product_id)
        packaging_ids = list(product.packaging.values_list("pk", flat=True))
        docs = list(
            scoped_docs.filter(
                Q(product=product) | Q(product__isnull=True, package_id__in=packaging_ids)
            ).distinct()
        )
        zip_name = f"{product.product_code}_documents.zip"
    else:
        messages.error(request, "Please select at least one document to download.")
        return redirect("documents")

    buffer = io.BytesIO()
    added = 0
    used_names = set()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        for doc in docs:
            if not doc.file or not doc.file.name or not doc.file.storage.exists(doc.file.name):
                continue
            filename = Path(doc.file.name).name
            if filename in used_names:
                stem = Path(filename).stem
                suffix = Path(filename).suffix
                filename = f"{stem}_{str(doc.pk)[:8]}{suffix}"
            used_names.add(filename)
            with doc.file.open("rb") as fh:
                zf.writestr(filename, fh.read())
            added += 1

    if added == 0:
        messages.error(request, "No downloadable PDF files were found for the selection.")
        return redirect("product_detail", product_id=product_id) if product_id else redirect("documents")

    buffer.seek(0)
    response = HttpResponse(buffer.getvalue(), content_type="application/zip")
    response["Content-Disposition"] = f'attachment; filename="{zip_name}"'
    return response


@login_required
def batches_view(request):
    """Dedicated exact-match Batch QCC search (unrestricted by country in MVP)."""
    if not _can_view_batches(request.user):
        raise PermissionDenied

    ctx = _shell_context(request, "batches")
    batch_query = (request.GET.get("batch") or request.GET.get("q") or "").strip()

    matched_batch = None
    searched = bool(batch_query)
    if searched:
        batch_qs = Batch.objects.select_related("product", "doc_type")
        if not request.user.is_staff and not request.user.has_perm("portal.view_batchuploadqueue"):
            batch_qs = batch_qs.filter(status=Batch.Status.RELEASED)
        matched_batch = batch_qs.filter(batch_number__iexact=batch_query).first()

    can_view_queue = request.user.has_perm("portal.view_batchuploadqueue")
    upload_queue = (
        BatchUploadQueue.objects.select_related("matched_product", "doc_type", "matched_batch")
        .order_by("-created_at")[:20]
        if can_view_queue
        else BatchUploadQueue.objects.none()
    )

    ctx.update(
        {
            "batch_query": batch_query,
            "searched": searched,
            "matched_batch": matched_batch,
            "can_view_queue": can_view_queue,
            "upload_queue": upload_queue,
        }
    )
    return render(request, "portal/batches.html", ctx)


@login_required
def batch_certificate_view(request, batch_id, download=False):
    """Serve a released Batch Quality Control Certificate PDF inline or as download."""
    if not _can_view_batches(request.user):
        raise PermissionDenied

    batch_qs = Batch.objects.all()
    if not request.user.is_staff and not request.user.has_perm("portal.view_batchuploadqueue"):
        batch_qs = batch_qs.filter(status=Batch.Status.RELEASED)
    batch = get_object_or_404(batch_qs, pk=batch_id)
    return _serve_file_response(batch.certificate, as_attachment=download)


@login_required
def profile_view(request):
    """Customer/user self-service profile and password update page."""
    ctx = _shell_context(request, "profile")
    user = request.user

    profile_initial = {
        "first_name": user.first_name,
        "last_name": user.last_name,
        "phone": user.phone,
        "company_name": user.company_name,
    }
    action = request.POST.get("action") if request.method == "POST" else None

    if action == "update_profile":
        profile_form = ProfileUpdateForm(request.POST)
        password_form = CustomerPasswordChangeForm(user)
        if profile_form.is_valid():
            user.first_name = profile_form.cleaned_data["first_name"].strip()
            user.last_name = profile_form.cleaned_data["last_name"].strip()
            user.phone = profile_form.cleaned_data.get("phone", "").strip()
            user.company_name = profile_form.cleaned_data.get("company_name", "").strip()
            user.updated_by = user
            user.save()
            messages.success(request, "Your profile contact details have been updated.")
            return redirect("profile")
    elif action == "change_password":
        profile_form = ProfileUpdateForm(initial=profile_initial)
        password_form = CustomerPasswordChangeForm(user, request.POST)
        if password_form.is_valid():
            user.set_password(password_form.cleaned_data["new_password"])
            user.updated_by = user
            user.save()
            update_session_auth_hash(request, user)
            messages.success(request, "Your password has been updated.")
            return redirect("profile")
    else:
        profile_form = ProfileUpdateForm(initial=profile_initial)
        password_form = CustomerPasswordChangeForm(user)

    ctx.update(
        {
            "profile_form": profile_form,
            "password_form": password_form,
        }
    )
    return render(request, "portal/profile.html", ctx)


def _entities_redirect(entity="all"):
    if entity and entity != "all":
        return redirect(f"{reverse('entities')}?{urlencode({'entity': entity})}")
    return redirect("entities")


def _build_entities_context(
    request,
    entity_form=None,
    country_form=None,
    open_modal="",
    edit_action="",
    edit_target_code="",
):
    """Build template context for the Entities & Countries management screen."""
    ctx = _shell_context(request, "entities")
    is_global = ctx["is_global"]
    selected_entity_id = ctx["selected_entity_id"]
    search_query = request.GET.get("q", "").strip()

    entities_qs = LegalEntity.objects.prefetch_related("countries").order_by("name")
    countries_qs = Country.objects.select_related("legal_entity").order_by("name")

    if is_global and selected_entity_id != "all":
        entities_qs = entities_qs.filter(pk=selected_entity_id)
        countries_qs = countries_qs.filter(legal_entity_id=selected_entity_id)
    elif not is_global:
        user_entity_ids = list(request.user.legal_entities.values_list("pk", flat=True))
        entities_qs = entities_qs.filter(pk__in=user_entity_ids)
        countries_qs = countries_qs.filter(legal_entity_id__in=user_entity_ids)

    if search_query:
        entities_qs = entities_qs.filter(
            Q(code__icontains=search_query) | Q(name__icontains=search_query)
        )
        countries_qs = countries_qs.filter(
            Q(code__icontains=search_query)
            | Q(name__icontains=search_query)
            | Q(legal_entity__name__icontains=search_query)
            | Q(legal_entity__code__icontains=search_query)
        )

    ctx.update(
        {
            "entities_list": entities_qs,
            "countries_list": countries_qs,
            "entity_form": entity_form or LegalEntityForm(),
            "country_form": country_form or CountryForm(),
            "open_modal": open_modal,
            "edit_action": edit_action,
            "edit_target_code": edit_target_code,
            "search_query": search_query,
        }
    )
    return ctx


@login_required
def entities_view(request):
    """Render the Entities & Countries management page."""
    if not (
        request.user.has_perm("portal.view_legalentity")
        or request.user.has_perm("portal.view_country")
    ):
        raise PermissionDenied
    return render(request, "portal/entities.html", _build_entities_context(request))


@login_required
@require_POST
@permission_required("portal.add_legalentity", raise_exception=True)
def entity_create_view(request):
    """Create a new LegalEntity."""
    form = LegalEntityForm(request.POST)
    if not form.is_valid():
        return render(
            request,
            "portal/entities.html",
            _build_entities_context(
                request,
                entity_form=form,
                open_modal="create-entity",
            ),
        )

    entity = LegalEntity.objects.create(
        code=form.cleaned_data["code"],
        name=form.cleaned_data["name"],
        created_by=request.user,
        updated_by=request.user,
    )
    messages.success(request, f"Created legal entity {entity.name} ({entity.code}).")
    return _entities_redirect(request.POST.get("entity", "all"))


PERMISSION_MATRIX_MODULES = [
    ("Legal Entities", "view_legalentity", "add_legalentity", "change_legalentity", "delete_legalentity", None),
    ("Countries", "view_country", "add_country", "change_country", "delete_country", None),
    ("Product Categories", "view_productcategory", "add_productcategory", "change_productcategory", "delete_productcategory", None),
    ("Products", "view_product", "add_product", "change_product", "delete_product", None),
    ("Packaging Variants", "view_productpackaging", "add_productpackaging", "change_productpackaging", "delete_productpackaging", None),
    ("Document Types", "view_documenttype", "add_documenttype", "change_documenttype", "delete_documenttype", None),
    ("Documents", "view_document", "add_document", "change_document", "delete_document", "publish_document"),
    ("Batches", "view_batch", "add_batch", "change_batch", "delete_batch", None),
    ("Batch Upload Queue", "view_batchuploadqueue", "add_batchuploadqueue", "change_batchuploadqueue", "delete_batchuploadqueue", None),
    ("Users", "view_user", "add_user", "change_user", "delete_user", None),
    ("LP Invitations & Approvals", None, "invite_user", None, None, "approve_user"),
    ("Global Workspace Scope", "view_all_entities", None, None, None, None),
    ("Activity Log", "view_activity_log", None, None, None, None),
    ("Outgoing Email Config", "view_outgoingmailconfig", "add_outgoingmailconfig", "change_outgoingmailconfig", "delete_outgoingmailconfig", None),
    ("Incoming Email Config", "view_incomingmailconfig", "add_incomingmailconfig", "change_incomingmailconfig", "delete_incomingmailconfig", None),
]


def _permissions_redirect(group_id=None):
    if group_id:
        return redirect(f"{reverse('permissions_matrix')}?{urlencode({'group': group_id})}")
    return redirect("permissions_matrix")


def _build_permissions_context(request, selected_group=None, group_form=None, open_modal=""):
    """Build template context for the Permissions Matrix screen."""
    ctx = _shell_context(request, "permissions")
    groups = list(Group.objects.prefetch_related("permissions").order_by("name"))
    if selected_group is None:
        req_group_id = request.GET.get("group")
        if req_group_id:
            selected_group = next((g for g in groups if str(g.pk) == str(req_group_id)), None)
        if selected_group is None and groups:
            selected_group = groups[0]

    perms_by_code = {
        p.codename: p
        for p in Permission.objects.filter(content_type__app_label="portal")
    }
    selected_perm_ids = (
        set(selected_group.permissions.values_list("pk", flat=True))
        if selected_group
        else set()
    )

    matrix_rows = []
    for label, read_c, create_c, edit_c, delete_c, publish_c in PERMISSION_MATRIX_MODULES:
        def _cell(codename):
            perm = perms_by_code.get(codename) if codename else None
            return {
                "perm": perm,
                "checked": perm.pk in selected_perm_ids if perm else False,
            }

        matrix_rows.append(
            {
                "label": label,
                "read": _cell(read_c),
                "create": _cell(create_c),
                "edit": _cell(edit_c),
                "delete": _cell(delete_c),
                "publish": _cell(publish_c),
            }
        )

    ctx.update(
        {
            "groups_list": groups,
            "selected_group": selected_group,
            "matrix_rows": matrix_rows,
            "group_form": group_form or GroupCreateForm(),
            "open_modal": open_modal,
            "can_manage_groups": request.user.is_superuser,
        }
    )
    return ctx


@login_required
def permissions_matrix_view(request):
    """Render the module-level Permissions Matrix across Django Groups."""
    if not (request.user.is_superuser or request.user.has_perm("auth.view_group")):
        raise PermissionDenied
    return render(
        request,
        "portal/permissions.html",
        _build_permissions_context(request),
    )


@login_required
@require_POST
def permissions_matrix_save_view(request, group_id):
    """Superuser-only endpoint to map module permissions onto a Django Group."""
    if not request.user.is_superuser:
        raise PermissionDenied

    target_group = get_object_or_404(Group, pk=group_id)
    selected_perm_ids = request.POST.getlist("permissions")
    allowed_perms = list(
        Permission.objects.filter(
            content_type__app_label="portal",
            pk__in=selected_perm_ids,
        )
    )
    target_group.permissions.set(allowed_perms)

    if request.POST.get("sync_members") == "1":
        portal_perm_ids = set(
            Permission.objects.filter(content_type__app_label="portal").values_list(
                "pk", flat=True
            )
        )
        for member in target_group.user_set.filter(is_superuser=False):
            non_portal = member.user_permissions.exclude(pk__in=portal_perm_ids)
            member.user_permissions.set(allowed_perms + list(non_portal))

    messages.success(request, f"Saved module permissions for group '{target_group.name}'.")
    return _permissions_redirect(target_group.pk)


@login_required
@require_POST
def group_create_view(request):
    """Superuser-only endpoint to create a new Django Group role template."""
    if not request.user.is_superuser:
        raise PermissionDenied

    form = GroupCreateForm(request.POST)
    if not form.is_valid():
        return render(
            request,
            "portal/permissions.html",
            _build_permissions_context(
                request,
                group_form=form,
                open_modal="create-group",
            ),
        )

    new_group = Group.objects.create(name=form.cleaned_data["name"])
    copy_from = form.cleaned_data.get("copy_from")
    if copy_from is not None:
        new_group.permissions.set(copy_from.permissions.all())

    messages.success(request, f"Created group '{new_group.name}'.")
    return _permissions_redirect(new_group.pk)


@login_required
@require_POST
@permission_required("portal.change_legalentity", raise_exception=True)
def entity_edit_view(request, entity_id):
    """Update an existing LegalEntity."""
    entity = get_object_or_404(LegalEntity, pk=entity_id)
    form = LegalEntityForm(request.POST, instance=entity)
    if not form.is_valid():
        return render(
            request,
            "portal/entities.html",
            _build_entities_context(
                request,
                entity_form=form,
                open_modal="edit-entity",
                edit_action=reverse("entity_edit", args=[entity.pk]),
            ),
        )

    entity.code = form.cleaned_data["code"]
    entity.name = form.cleaned_data["name"]
    entity.updated_by = request.user
    entity.save()
    messages.success(request, f"Updated legal entity {entity.name} ({entity.code}).")
    return _entities_redirect(request.POST.get("entity", "all"))


PERMISSION_MATRIX_MODULES = [
    ("Legal Entities", "view_legalentity", "add_legalentity", "change_legalentity", "delete_legalentity", None),
    ("Countries", "view_country", "add_country", "change_country", "delete_country", None),
    ("Product Categories", "view_productcategory", "add_productcategory", "change_productcategory", "delete_productcategory", None),
    ("Products", "view_product", "add_product", "change_product", "delete_product", None),
    ("Packaging Variants", "view_productpackaging", "add_productpackaging", "change_productpackaging", "delete_productpackaging", None),
    ("Document Types", "view_documenttype", "add_documenttype", "change_documenttype", "delete_documenttype", None),
    ("Documents", "view_document", "add_document", "change_document", "delete_document", "publish_document"),
    ("Batches", "view_batch", "add_batch", "change_batch", "delete_batch", None),
    ("Batch Upload Queue", "view_batchuploadqueue", "add_batchuploadqueue", "change_batchuploadqueue", "delete_batchuploadqueue", None),
    ("Users", "view_user", "add_user", "change_user", "delete_user", None),
    ("LP Invitations & Approvals", None, "invite_user", None, None, "approve_user"),
    ("Global Workspace Scope", "view_all_entities", None, None, None, None),
    ("Activity Log", "view_activity_log", None, None, None, None),
    ("Outgoing Email Config", "view_outgoingmailconfig", "add_outgoingmailconfig", "change_outgoingmailconfig", "delete_outgoingmailconfig", None),
    ("Incoming Email Config", "view_incomingmailconfig", "add_incomingmailconfig", "change_incomingmailconfig", "delete_incomingmailconfig", None),
]


def _permissions_redirect(group_id=None):
    if group_id:
        return redirect(f"{reverse('permissions_matrix')}?{urlencode({'group': group_id})}")
    return redirect("permissions_matrix")


def _build_permissions_context(request, selected_group=None, group_form=None, open_modal=""):
    """Build template context for the Permissions Matrix screen."""
    ctx = _shell_context(request, "permissions")
    groups = list(Group.objects.prefetch_related("permissions").order_by("name"))
    if selected_group is None:
        req_group_id = request.GET.get("group")
        if req_group_id:
            selected_group = next((g for g in groups if str(g.pk) == str(req_group_id)), None)
        if selected_group is None and groups:
            selected_group = groups[0]

    perms_by_code = {
        p.codename: p
        for p in Permission.objects.filter(content_type__app_label="portal")
    }
    selected_perm_ids = (
        set(selected_group.permissions.values_list("pk", flat=True))
        if selected_group
        else set()
    )

    matrix_rows = []
    for label, read_c, create_c, edit_c, delete_c, publish_c in PERMISSION_MATRIX_MODULES:
        def _cell(codename):
            perm = perms_by_code.get(codename) if codename else None
            return {
                "perm": perm,
                "checked": perm.pk in selected_perm_ids if perm else False,
            }

        matrix_rows.append(
            {
                "label": label,
                "read": _cell(read_c),
                "create": _cell(create_c),
                "edit": _cell(edit_c),
                "delete": _cell(delete_c),
                "publish": _cell(publish_c),
            }
        )

    ctx.update(
        {
            "groups_list": groups,
            "selected_group": selected_group,
            "matrix_rows": matrix_rows,
            "group_form": group_form or GroupCreateForm(),
            "open_modal": open_modal,
            "can_manage_groups": request.user.is_superuser,
        }
    )
    return ctx


@login_required
def permissions_matrix_view(request):
    """Render the module-level Permissions Matrix across Django Groups."""
    if not (request.user.is_superuser or request.user.has_perm("auth.view_group")):
        raise PermissionDenied
    return render(
        request,
        "portal/permissions.html",
        _build_permissions_context(request),
    )


@login_required
@require_POST
def permissions_matrix_save_view(request, group_id):
    """Superuser-only endpoint to map module permissions onto a Django Group."""
    if not request.user.is_superuser:
        raise PermissionDenied

    target_group = get_object_or_404(Group, pk=group_id)
    selected_perm_ids = request.POST.getlist("permissions")
    allowed_perms = list(
        Permission.objects.filter(
            content_type__app_label="portal",
            pk__in=selected_perm_ids,
        )
    )
    target_group.permissions.set(allowed_perms)

    if request.POST.get("sync_members") == "1":
        portal_perm_ids = set(
            Permission.objects.filter(content_type__app_label="portal").values_list(
                "pk", flat=True
            )
        )
        for member in target_group.user_set.filter(is_superuser=False):
            non_portal = member.user_permissions.exclude(pk__in=portal_perm_ids)
            member.user_permissions.set(allowed_perms + list(non_portal))

    messages.success(request, f"Saved module permissions for group '{target_group.name}'.")
    return _permissions_redirect(target_group.pk)


@login_required
@require_POST
def group_create_view(request):
    """Superuser-only endpoint to create a new Django Group role template."""
    if not request.user.is_superuser:
        raise PermissionDenied

    form = GroupCreateForm(request.POST)
    if not form.is_valid():
        return render(
            request,
            "portal/permissions.html",
            _build_permissions_context(
                request,
                group_form=form,
                open_modal="create-group",
            ),
        )

    new_group = Group.objects.create(name=form.cleaned_data["name"])
    copy_from = form.cleaned_data.get("copy_from")
    if copy_from is not None:
        new_group.permissions.set(copy_from.permissions.all())

    messages.success(request, f"Created group '{new_group.name}'.")
    return _permissions_redirect(new_group.pk)


@login_required
@require_POST
@permission_required("portal.delete_legalentity", raise_exception=True)
def entity_delete_view(request, entity_id):
    """Delete an unlinked LegalEntity or report protected references."""
    entity = get_object_or_404(LegalEntity, pk=entity_id)
    label = f"{entity.name} ({entity.code})"
    try:
        entity.delete()
        messages.success(request, f"Deleted legal entity {label}.")
    except ProtectedError:
        messages.error(
            request,
            f"Cannot delete {label} while countries or catalog records are linked to it.",
        )
    return _entities_redirect(request.POST.get("entity", "all"))


PERMISSION_MATRIX_MODULES = [
    ("Legal Entities", "view_legalentity", "add_legalentity", "change_legalentity", "delete_legalentity", None),
    ("Countries", "view_country", "add_country", "change_country", "delete_country", None),
    ("Product Categories", "view_productcategory", "add_productcategory", "change_productcategory", "delete_productcategory", None),
    ("Products", "view_product", "add_product", "change_product", "delete_product", None),
    ("Packaging Variants", "view_productpackaging", "add_productpackaging", "change_productpackaging", "delete_productpackaging", None),
    ("Document Types", "view_documenttype", "add_documenttype", "change_documenttype", "delete_documenttype", None),
    ("Documents", "view_document", "add_document", "change_document", "delete_document", "publish_document"),
    ("Batches", "view_batch", "add_batch", "change_batch", "delete_batch", None),
    ("Batch Upload Queue", "view_batchuploadqueue", "add_batchuploadqueue", "change_batchuploadqueue", "delete_batchuploadqueue", None),
    ("Users", "view_user", "add_user", "change_user", "delete_user", None),
    ("LP Invitations & Approvals", None, "invite_user", None, None, "approve_user"),
    ("Global Workspace Scope", "view_all_entities", None, None, None, None),
    ("Activity Log", "view_activity_log", None, None, None, None),
    ("Outgoing Email Config", "view_outgoingmailconfig", "add_outgoingmailconfig", "change_outgoingmailconfig", "delete_outgoingmailconfig", None),
    ("Incoming Email Config", "view_incomingmailconfig", "add_incomingmailconfig", "change_incomingmailconfig", "delete_incomingmailconfig", None),
]


def _permissions_redirect(group_id=None):
    if group_id:
        return redirect(f"{reverse('permissions_matrix')}?{urlencode({'group': group_id})}")
    return redirect("permissions_matrix")


def _build_permissions_context(request, selected_group=None, group_form=None, open_modal=""):
    """Build template context for the Permissions Matrix screen."""
    ctx = _shell_context(request, "permissions")
    groups = list(Group.objects.prefetch_related("permissions").order_by("name"))
    if selected_group is None:
        req_group_id = request.GET.get("group")
        if req_group_id:
            selected_group = next((g for g in groups if str(g.pk) == str(req_group_id)), None)
        if selected_group is None and groups:
            selected_group = groups[0]

    perms_by_code = {
        p.codename: p
        for p in Permission.objects.filter(content_type__app_label="portal")
    }
    selected_perm_ids = (
        set(selected_group.permissions.values_list("pk", flat=True))
        if selected_group
        else set()
    )

    matrix_rows = []
    for label, read_c, create_c, edit_c, delete_c, publish_c in PERMISSION_MATRIX_MODULES:
        def _cell(codename):
            perm = perms_by_code.get(codename) if codename else None
            return {
                "perm": perm,
                "checked": perm.pk in selected_perm_ids if perm else False,
            }

        matrix_rows.append(
            {
                "label": label,
                "read": _cell(read_c),
                "create": _cell(create_c),
                "edit": _cell(edit_c),
                "delete": _cell(delete_c),
                "publish": _cell(publish_c),
            }
        )

    ctx.update(
        {
            "groups_list": groups,
            "selected_group": selected_group,
            "matrix_rows": matrix_rows,
            "group_form": group_form or GroupCreateForm(),
            "open_modal": open_modal,
            "can_manage_groups": request.user.is_superuser,
        }
    )
    return ctx


@login_required
def permissions_matrix_view(request):
    """Render the module-level Permissions Matrix across Django Groups."""
    if not (request.user.is_superuser or request.user.has_perm("auth.view_group")):
        raise PermissionDenied
    return render(
        request,
        "portal/permissions.html",
        _build_permissions_context(request),
    )


@login_required
@require_POST
def permissions_matrix_save_view(request, group_id):
    """Superuser-only endpoint to map module permissions onto a Django Group."""
    if not request.user.is_superuser:
        raise PermissionDenied

    target_group = get_object_or_404(Group, pk=group_id)
    selected_perm_ids = request.POST.getlist("permissions")
    allowed_perms = list(
        Permission.objects.filter(
            content_type__app_label="portal",
            pk__in=selected_perm_ids,
        )
    )
    target_group.permissions.set(allowed_perms)

    if request.POST.get("sync_members") == "1":
        portal_perm_ids = set(
            Permission.objects.filter(content_type__app_label="portal").values_list(
                "pk", flat=True
            )
        )
        for member in target_group.user_set.filter(is_superuser=False):
            non_portal = member.user_permissions.exclude(pk__in=portal_perm_ids)
            member.user_permissions.set(allowed_perms + list(non_portal))

    messages.success(request, f"Saved module permissions for group '{target_group.name}'.")
    return _permissions_redirect(target_group.pk)


@login_required
@require_POST
def group_create_view(request):
    """Superuser-only endpoint to create a new Django Group role template."""
    if not request.user.is_superuser:
        raise PermissionDenied

    form = GroupCreateForm(request.POST)
    if not form.is_valid():
        return render(
            request,
            "portal/permissions.html",
            _build_permissions_context(
                request,
                group_form=form,
                open_modal="create-group",
            ),
        )

    new_group = Group.objects.create(name=form.cleaned_data["name"])
    copy_from = form.cleaned_data.get("copy_from")
    if copy_from is not None:
        new_group.permissions.set(copy_from.permissions.all())

    messages.success(request, f"Created group '{new_group.name}'.")
    return _permissions_redirect(new_group.pk)


@login_required
@require_POST
@permission_required("portal.add_country", raise_exception=True)
def country_create_view(request):
    """Create a new operating Country assigned to a LegalEntity."""
    form = CountryForm(request.POST)
    if not form.is_valid():
        return render(
            request,
            "portal/entities.html",
            _build_entities_context(
                request,
                country_form=form,
                open_modal="create-country",
            ),
        )

    country = Country.objects.create(
        code=form.cleaned_data["code"],
        name=form.cleaned_data["name"],
        legal_entity=form.cleaned_data["legal_entity"],
        created_by=request.user,
        updated_by=request.user,
    )
    messages.success(request, f"Created country {country.name} ({country.code}).")
    return _entities_redirect(request.POST.get("entity", "all"))


PERMISSION_MATRIX_MODULES = [
    ("Legal Entities", "view_legalentity", "add_legalentity", "change_legalentity", "delete_legalentity", None),
    ("Countries", "view_country", "add_country", "change_country", "delete_country", None),
    ("Product Categories", "view_productcategory", "add_productcategory", "change_productcategory", "delete_productcategory", None),
    ("Products", "view_product", "add_product", "change_product", "delete_product", None),
    ("Packaging Variants", "view_productpackaging", "add_productpackaging", "change_productpackaging", "delete_productpackaging", None),
    ("Document Types", "view_documenttype", "add_documenttype", "change_documenttype", "delete_documenttype", None),
    ("Documents", "view_document", "add_document", "change_document", "delete_document", "publish_document"),
    ("Batches", "view_batch", "add_batch", "change_batch", "delete_batch", None),
    ("Batch Upload Queue", "view_batchuploadqueue", "add_batchuploadqueue", "change_batchuploadqueue", "delete_batchuploadqueue", None),
    ("Users", "view_user", "add_user", "change_user", "delete_user", None),
    ("LP Invitations & Approvals", None, "invite_user", None, None, "approve_user"),
    ("Global Workspace Scope", "view_all_entities", None, None, None, None),
    ("Activity Log", "view_activity_log", None, None, None, None),
    ("Outgoing Email Config", "view_outgoingmailconfig", "add_outgoingmailconfig", "change_outgoingmailconfig", "delete_outgoingmailconfig", None),
    ("Incoming Email Config", "view_incomingmailconfig", "add_incomingmailconfig", "change_incomingmailconfig", "delete_incomingmailconfig", None),
]


def _permissions_redirect(group_id=None):
    if group_id:
        return redirect(f"{reverse('permissions_matrix')}?{urlencode({'group': group_id})}")
    return redirect("permissions_matrix")


def _build_permissions_context(request, selected_group=None, group_form=None, open_modal=""):
    """Build template context for the Permissions Matrix screen."""
    ctx = _shell_context(request, "permissions")
    groups = list(Group.objects.prefetch_related("permissions").order_by("name"))
    if selected_group is None:
        req_group_id = request.GET.get("group")
        if req_group_id:
            selected_group = next((g for g in groups if str(g.pk) == str(req_group_id)), None)
        if selected_group is None and groups:
            selected_group = groups[0]

    perms_by_code = {
        p.codename: p
        for p in Permission.objects.filter(content_type__app_label="portal")
    }
    selected_perm_ids = (
        set(selected_group.permissions.values_list("pk", flat=True))
        if selected_group
        else set()
    )

    matrix_rows = []
    for label, read_c, create_c, edit_c, delete_c, publish_c in PERMISSION_MATRIX_MODULES:
        def _cell(codename):
            perm = perms_by_code.get(codename) if codename else None
            return {
                "perm": perm,
                "checked": perm.pk in selected_perm_ids if perm else False,
            }

        matrix_rows.append(
            {
                "label": label,
                "read": _cell(read_c),
                "create": _cell(create_c),
                "edit": _cell(edit_c),
                "delete": _cell(delete_c),
                "publish": _cell(publish_c),
            }
        )

    ctx.update(
        {
            "groups_list": groups,
            "selected_group": selected_group,
            "matrix_rows": matrix_rows,
            "group_form": group_form or GroupCreateForm(),
            "open_modal": open_modal,
            "can_manage_groups": request.user.is_superuser,
        }
    )
    return ctx


@login_required
def permissions_matrix_view(request):
    """Render the module-level Permissions Matrix across Django Groups."""
    if not (request.user.is_superuser or request.user.has_perm("auth.view_group")):
        raise PermissionDenied
    return render(
        request,
        "portal/permissions.html",
        _build_permissions_context(request),
    )


@login_required
@require_POST
def permissions_matrix_save_view(request, group_id):
    """Superuser-only endpoint to map module permissions onto a Django Group."""
    if not request.user.is_superuser:
        raise PermissionDenied

    target_group = get_object_or_404(Group, pk=group_id)
    selected_perm_ids = request.POST.getlist("permissions")
    allowed_perms = list(
        Permission.objects.filter(
            content_type__app_label="portal",
            pk__in=selected_perm_ids,
        )
    )
    target_group.permissions.set(allowed_perms)

    if request.POST.get("sync_members") == "1":
        portal_perm_ids = set(
            Permission.objects.filter(content_type__app_label="portal").values_list(
                "pk", flat=True
            )
        )
        for member in target_group.user_set.filter(is_superuser=False):
            non_portal = member.user_permissions.exclude(pk__in=portal_perm_ids)
            member.user_permissions.set(allowed_perms + list(non_portal))

    messages.success(request, f"Saved module permissions for group '{target_group.name}'.")
    return _permissions_redirect(target_group.pk)


@login_required
@require_POST
def group_create_view(request):
    """Superuser-only endpoint to create a new Django Group role template."""
    if not request.user.is_superuser:
        raise PermissionDenied

    form = GroupCreateForm(request.POST)
    if not form.is_valid():
        return render(
            request,
            "portal/permissions.html",
            _build_permissions_context(
                request,
                group_form=form,
                open_modal="create-group",
            ),
        )

    new_group = Group.objects.create(name=form.cleaned_data["name"])
    copy_from = form.cleaned_data.get("copy_from")
    if copy_from is not None:
        new_group.permissions.set(copy_from.permissions.all())

    messages.success(request, f"Created group '{new_group.name}'.")
    return _permissions_redirect(new_group.pk)


@login_required
@require_POST
@permission_required("portal.change_country", raise_exception=True)
def country_edit_view(request, country_code):
    """Update a Country's name or governing LegalEntity (auto-syncs assigned users)."""
    country = get_object_or_404(Country, pk=country_code)
    form = CountryForm(request.POST, instance=country)
    if not form.is_valid():
        return render(
            request,
            "portal/entities.html",
            _build_entities_context(
                request,
                country_form=form,
                open_modal="edit-country",
                edit_action=reverse("country_edit", args=[country.code]),
                edit_target_code=country.code,
            ),
        )

    country.name = form.cleaned_data["name"]
    country.legal_entity = form.cleaned_data["legal_entity"]
    country.updated_by = request.user
    country.save()
    messages.success(request, f"Updated country {country.name} ({country.code}).")
    return _entities_redirect(request.POST.get("entity", "all"))


PERMISSION_MATRIX_MODULES = [
    ("Legal Entities", "view_legalentity", "add_legalentity", "change_legalentity", "delete_legalentity", None),
    ("Countries", "view_country", "add_country", "change_country", "delete_country", None),
    ("Product Categories", "view_productcategory", "add_productcategory", "change_productcategory", "delete_productcategory", None),
    ("Products", "view_product", "add_product", "change_product", "delete_product", None),
    ("Packaging Variants", "view_productpackaging", "add_productpackaging", "change_productpackaging", "delete_productpackaging", None),
    ("Document Types", "view_documenttype", "add_documenttype", "change_documenttype", "delete_documenttype", None),
    ("Documents", "view_document", "add_document", "change_document", "delete_document", "publish_document"),
    ("Batches", "view_batch", "add_batch", "change_batch", "delete_batch", None),
    ("Batch Upload Queue", "view_batchuploadqueue", "add_batchuploadqueue", "change_batchuploadqueue", "delete_batchuploadqueue", None),
    ("Users", "view_user", "add_user", "change_user", "delete_user", None),
    ("LP Invitations & Approvals", None, "invite_user", None, None, "approve_user"),
    ("Global Workspace Scope", "view_all_entities", None, None, None, None),
    ("Activity Log", "view_activity_log", None, None, None, None),
    ("Outgoing Email Config", "view_outgoingmailconfig", "add_outgoingmailconfig", "change_outgoingmailconfig", "delete_outgoingmailconfig", None),
    ("Incoming Email Config", "view_incomingmailconfig", "add_incomingmailconfig", "change_incomingmailconfig", "delete_incomingmailconfig", None),
]


def _permissions_redirect(group_id=None):
    if group_id:
        return redirect(f"{reverse('permissions_matrix')}?{urlencode({'group': group_id})}")
    return redirect("permissions_matrix")


def _build_permissions_context(request, selected_group=None, group_form=None, open_modal=""):
    """Build template context for the Permissions Matrix screen."""
    ctx = _shell_context(request, "permissions")
    groups = list(Group.objects.prefetch_related("permissions").order_by("name"))
    if selected_group is None:
        req_group_id = request.GET.get("group")
        if req_group_id:
            selected_group = next((g for g in groups if str(g.pk) == str(req_group_id)), None)
        if selected_group is None and groups:
            selected_group = groups[0]

    perms_by_code = {
        p.codename: p
        for p in Permission.objects.filter(content_type__app_label="portal")
    }
    selected_perm_ids = (
        set(selected_group.permissions.values_list("pk", flat=True))
        if selected_group
        else set()
    )

    matrix_rows = []
    for label, read_c, create_c, edit_c, delete_c, publish_c in PERMISSION_MATRIX_MODULES:
        def _cell(codename):
            perm = perms_by_code.get(codename) if codename else None
            return {
                "perm": perm,
                "checked": perm.pk in selected_perm_ids if perm else False,
            }

        matrix_rows.append(
            {
                "label": label,
                "read": _cell(read_c),
                "create": _cell(create_c),
                "edit": _cell(edit_c),
                "delete": _cell(delete_c),
                "publish": _cell(publish_c),
            }
        )

    ctx.update(
        {
            "groups_list": groups,
            "selected_group": selected_group,
            "matrix_rows": matrix_rows,
            "group_form": group_form or GroupCreateForm(),
            "open_modal": open_modal,
            "can_manage_groups": request.user.is_superuser,
        }
    )
    return ctx


@login_required
def permissions_matrix_view(request):
    """Render the module-level Permissions Matrix across Django Groups."""
    if not (request.user.is_superuser or request.user.has_perm("auth.view_group")):
        raise PermissionDenied
    return render(
        request,
        "portal/permissions.html",
        _build_permissions_context(request),
    )


@login_required
@require_POST
def permissions_matrix_save_view(request, group_id):
    """Superuser-only endpoint to map module permissions onto a Django Group."""
    if not request.user.is_superuser:
        raise PermissionDenied

    target_group = get_object_or_404(Group, pk=group_id)
    selected_perm_ids = request.POST.getlist("permissions")
    allowed_perms = list(
        Permission.objects.filter(
            content_type__app_label="portal",
            pk__in=selected_perm_ids,
        )
    )
    target_group.permissions.set(allowed_perms)

    if request.POST.get("sync_members") == "1":
        portal_perm_ids = set(
            Permission.objects.filter(content_type__app_label="portal").values_list(
                "pk", flat=True
            )
        )
        for member in target_group.user_set.filter(is_superuser=False):
            non_portal = member.user_permissions.exclude(pk__in=portal_perm_ids)
            member.user_permissions.set(allowed_perms + list(non_portal))

    messages.success(request, f"Saved module permissions for group '{target_group.name}'.")
    return _permissions_redirect(target_group.pk)


@login_required
@require_POST
def group_create_view(request):
    """Superuser-only endpoint to create a new Django Group role template."""
    if not request.user.is_superuser:
        raise PermissionDenied

    form = GroupCreateForm(request.POST)
    if not form.is_valid():
        return render(
            request,
            "portal/permissions.html",
            _build_permissions_context(
                request,
                group_form=form,
                open_modal="create-group",
            ),
        )

    new_group = Group.objects.create(name=form.cleaned_data["name"])
    copy_from = form.cleaned_data.get("copy_from")
    if copy_from is not None:
        new_group.permissions.set(copy_from.permissions.all())

    messages.success(request, f"Created group '{new_group.name}'.")
    return _permissions_redirect(new_group.pk)


@login_required
@require_POST
@permission_required("portal.delete_country", raise_exception=True)
def country_delete_view(request, country_code):
    """Delete an unlinked Country or report protected document references."""
    country = get_object_or_404(Country, pk=country_code)
    label = f"{country.name} ({country.code})"
    affected_users = list(country.users.all())
    try:
        country.delete()
        for u in affected_users:
            u.sync_legal_entities()
        messages.success(request, f"Deleted country {label}.")
    except ProtectedError:
        messages.error(
            request,
            f"Cannot delete {label} while regulatory documents are linked to it.",
        )
    return _entities_redirect(request.POST.get("entity", "all"))


PERMISSION_MATRIX_MODULES = [
    ("Legal Entities", "view_legalentity", "add_legalentity", "change_legalentity", "delete_legalentity", None),
    ("Countries", "view_country", "add_country", "change_country", "delete_country", None),
    ("Product Categories", "view_productcategory", "add_productcategory", "change_productcategory", "delete_productcategory", None),
    ("Products", "view_product", "add_product", "change_product", "delete_product", None),
    ("Packaging Variants", "view_productpackaging", "add_productpackaging", "change_productpackaging", "delete_productpackaging", None),
    ("Document Types", "view_documenttype", "add_documenttype", "change_documenttype", "delete_documenttype", None),
    ("Documents", "view_document", "add_document", "change_document", "delete_document", "publish_document"),
    ("Batches", "view_batch", "add_batch", "change_batch", "delete_batch", None),
    ("Batch Upload Queue", "view_batchuploadqueue", "add_batchuploadqueue", "change_batchuploadqueue", "delete_batchuploadqueue", None),
    ("Users", "view_user", "add_user", "change_user", "delete_user", None),
    ("LP Invitations & Approvals", None, "invite_user", None, None, "approve_user"),
    ("Global Workspace Scope", "view_all_entities", None, None, None, None),
    ("Activity Log", "view_activity_log", None, None, None, None),
    ("Outgoing Email Config", "view_outgoingmailconfig", "add_outgoingmailconfig", "change_outgoingmailconfig", "delete_outgoingmailconfig", None),
    ("Incoming Email Config", "view_incomingmailconfig", "add_incomingmailconfig", "change_incomingmailconfig", "delete_incomingmailconfig", None),
]


def _permissions_redirect(group_id=None):
    if group_id:
        return redirect(f"{reverse('permissions_matrix')}?{urlencode({'group': group_id})}")
    return redirect("permissions_matrix")


def _build_permissions_context(request, selected_group=None, group_form=None, open_modal=""):
    """Build template context for the Permissions Matrix screen."""
    ctx = _shell_context(request, "permissions")
    groups = list(Group.objects.prefetch_related("permissions").order_by("name"))
    if selected_group is None:
        req_group_id = request.GET.get("group")
        if req_group_id:
            selected_group = next((g for g in groups if str(g.pk) == str(req_group_id)), None)
        if selected_group is None and groups:
            selected_group = groups[0]

    perms_by_code = {
        p.codename: p
        for p in Permission.objects.filter(content_type__app_label="portal")
    }
    selected_perm_ids = (
        set(selected_group.permissions.values_list("pk", flat=True))
        if selected_group
        else set()
    )

    matrix_rows = []
    for label, read_c, create_c, edit_c, delete_c, publish_c in PERMISSION_MATRIX_MODULES:
        def _cell(codename):
            perm = perms_by_code.get(codename) if codename else None
            return {
                "perm": perm,
                "checked": perm.pk in selected_perm_ids if perm else False,
            }

        matrix_rows.append(
            {
                "label": label,
                "read": _cell(read_c),
                "create": _cell(create_c),
                "edit": _cell(edit_c),
                "delete": _cell(delete_c),
                "publish": _cell(publish_c),
            }
        )

    ctx.update(
        {
            "groups_list": groups,
            "selected_group": selected_group,
            "matrix_rows": matrix_rows,
            "group_form": group_form or GroupCreateForm(),
            "open_modal": open_modal,
            "can_manage_groups": request.user.is_superuser,
        }
    )
    return ctx


@login_required
def permissions_matrix_view(request):
    """Render the module-level Permissions Matrix across Django Groups."""
    if not (request.user.is_superuser or request.user.has_perm("auth.view_group")):
        raise PermissionDenied
    return render(
        request,
        "portal/permissions.html",
        _build_permissions_context(request),
    )


@login_required
@require_POST
def permissions_matrix_save_view(request, group_id):
    """Superuser-only endpoint to map module permissions onto a Django Group."""
    if not request.user.is_superuser:
        raise PermissionDenied

    target_group = get_object_or_404(Group, pk=group_id)
    selected_perm_ids = request.POST.getlist("permissions")
    allowed_perms = list(
        Permission.objects.filter(
            content_type__app_label="portal",
            pk__in=selected_perm_ids,
        )
    )
    target_group.permissions.set(allowed_perms)

    if request.POST.get("sync_members") == "1":
        portal_perm_ids = set(
            Permission.objects.filter(content_type__app_label="portal").values_list(
                "pk", flat=True
            )
        )
        for member in target_group.user_set.filter(is_superuser=False):
            non_portal = member.user_permissions.exclude(pk__in=portal_perm_ids)
            member.user_permissions.set(allowed_perms + list(non_portal))

    messages.success(request, f"Saved module permissions for group '{target_group.name}'.")
    return _permissions_redirect(target_group.pk)


@login_required
@require_POST
def group_create_view(request):
    """Superuser-only endpoint to create a new Django Group role template."""
    if not request.user.is_superuser:
        raise PermissionDenied

    form = GroupCreateForm(request.POST)
    if not form.is_valid():
        return render(
            request,
            "portal/permissions.html",
            _build_permissions_context(
                request,
                group_form=form,
                open_modal="create-group",
            ),
        )

    new_group = Group.objects.create(name=form.cleaned_data["name"])
    copy_from = form.cleaned_data.get("copy_from")
    if copy_from is not None:
        new_group.permissions.set(copy_from.permissions.all())

    messages.success(request, f"Created group '{new_group.name}'.")
    return _permissions_redirect(new_group.pk)
