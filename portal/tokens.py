from django.contrib.auth.tokens import PasswordResetTokenGenerator


class InvitationTokenGenerator(PasswordResetTokenGenerator):
    """Single-use expiring token generator for user invitations."""

    def _make_hash_value(self, user, timestamp):
        return f"{user.pk}{user.password}{user.email}{timestamp}"


invitation_token_generator = InvitationTokenGenerator()
