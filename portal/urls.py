from django.urls import path

from . import views

urlpatterns = [
    path("", views.dashboard_view, name="home"),
    path("dashboard/", views.dashboard_view, name="dashboard"),
    path("products/", views.products_view, name="products"),
    path("products/<uuid:product_id>/", views.product_detail_view, name="product_detail"),
    path("documents/", views.documents_view, name="documents"),
    path(
        "documents/<uuid:doc_id>/preview/",
        views.document_file_view,
        {"download": False},
        name="document_preview",
    ),
    path(
        "documents/<uuid:doc_id>/download/",
        views.document_file_view,
        {"download": True},
        name="document_download",
    ),
    path("documents/download-zip/", views.documents_zip_view, name="documents_zip"),
    path("batches/", views.batches_view, name="batches"),
    path(
        "batches/<uuid:batch_id>/preview/",
        views.batch_certificate_view,
        {"download": False},
        name="batch_certificate_preview",
    ),
    path(
        "batches/<uuid:batch_id>/download/",
        views.batch_certificate_view,
        {"download": True},
        name="batch_certificate_download",
    ),
    path("profile/", views.profile_view, name="profile"),
    path("users/", views.users_view, name="users"),
    path("users/invite/", views.invite_user_view, name="invite_user"),
    path("users/create/", views.create_user_view, name="create_user"),
    path("users/<uuid:user_id>/edit/", views.user_edit_view, name="user_edit"),
    path("users/<uuid:user_id>/approve/", views.user_approve_view, name="user_approve"),
    path("users/<uuid:user_id>/reject/", views.user_reject_view, name="user_reject"),
    path(
        "users/<uuid:user_id>/toggle-status/",
        views.user_toggle_status_view,
        name="user_toggle_status",
    ),
    path(
        "users/<uuid:user_id>/resend-invite/",
        views.user_resend_invite_view,
        name="user_resend_invite",
    ),
    path("invite/<uidb64>/<token>/", views.accept_invite_view, name="accept_invite"),
    path("login/", views.login_view, name="login"),
    path("signup/", views.signup_view, name="signup"),
    path("logout/", views.logout_view, name="logout"),
]
