from collections import defaultdict
from urllib.parse import urlencode

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import login as auth_login, logout as auth_logout
from django.contrib.auth.decorators import login_required, permission_required
from django.contrib.auth.models import Group, Permission
from django.core.mail import send_mail
from django.db.models import Q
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
    CreateUserForm,
    CustomerRegistrationForm,
    InviteUserForm,
    LoginForm,
)
from .models import Batch, BatchUploadQueue, Country, Document, LegalEntity, User
from .tokens import invitation_token_generator


def _is_global_scope(user):
    """True if user can view and switch across all legal entities."""
    return user.is_superuser or user.has_perm("portal.view_all_entities")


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

    ctx.update(
        {
            "can_review_approvals": can_review_approvals,
            "can_view_activity": can_view_activity,
            "can_view_batch_queue": can_view_batch_queue,
            "pending_approvals": pending_approvals,
            "unpublished_docs_count": unpublished_docs_count,
            "recent_batch_queue": recent_batch_queue,
            "recent_activity": recent_activity,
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
