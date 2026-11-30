"""Majd Aboul Hosn's independent playbook and response action service."""
import click
from pathlib import Path

from app.common.service_runtime import new_app
from app.database.connection import get_db


def create_app(test_config=None):
    app = new_app('playbooks', test_config)
    from app.services.playbooks.routes import bp
    app.register_blueprint(bp)
    from app.common.majd_errors import install_majd_error_handling
    install_majd_error_handling(app, '/MajdAboulHosn/playbooks')
    from app.common.majd_breaker import install_majd_breakers
    install_majd_breakers(app, '/MajdAboulHosn/playbooks', ['identity', 'identity-lookup', 'assets', 'vulnerabilities'])
    from app.common import majd_health as health
    health.install_majd_health(app, '/MajdAboulHosn/playbooks',
        tables=['playbooks', 'response_actions', 'response_action_history', 'users'],
        http_checks=[('identity', health.identity_url, True),
                     ('assignee_lookup', health.recipient_lookup_url, True),
                     ('audit', health.audit_url, False)],
        required_settings=['NOTIFICATION_IDENTITY_TOKEN'])

    @app.cli.command('init-db')
    @click.option('--backup', required=True, type=click.Path(dir_okay=False))
    def init_db_command(backup):
        """Stop writers first. Back up before adding Service 9 schema."""
        from app.services.playbooks.migrations import initialize
        try:
            if not Path(app.config['DATABASE']).is_file():
                raise ValueError('Shared identity database does not exist; no database was created')
            changed = initialize(get_db(), backup)
        except (ValueError, OSError) as exc:
            raise click.ClickException(str(exc)) from exc
        click.echo('Playbook schema added; backup preserved' if changed else 'Playbook schema already initialized')

    return app
