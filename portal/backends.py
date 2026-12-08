from django.contrib.auth.backends import ModelBackend


class UserPermissionsOnlyBackend(ModelBackend):
    """
    Evaluate user permissions strictly from user.user_permissions (plus is_superuser).
    Django Groups serve as permission templates and display role labels, so admins
    can both add extra permissions and revoke group-default permissions per user.
    """

    def get_group_permissions(self, user_obj, obj=None):
        return set()
