import click

from . import __version__


@click.command()
@click.argument('target', type=click.Path(exists=True))
@click.option('--output-dir', default='./audit-output', help='Output directory')
@click.option('--skip-echidna', is_flag=True, help='Skip Echidna (faster, less thorough)')
@click.option('--skip-llm', is_flag=True, help='Skip all LLM calls (offline mode)')
@click.option('--timeout', default=120, help='Echidna timeout per contract in seconds')
@click.option(
    '--severity-threshold', default='LOW',
    type=click.Choice(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']),
    help='Minimum severity to include in report'
)
@click.option(
    '--format', 'output_format', default='both',
    type=click.Choice(['json', 'markdown', 'both']),
    help='Output format'
)
@click.version_option(__version__, prog_name="smartaudit")
def audit(target, output_dir, skip_echidna, skip_llm, timeout,
          severity_threshold, output_format):
    """
    SmartAudit: AI-powered smart contract security analysis.

    TARGET: path to .sol file or directory containing Solidity contracts
    """
    from .orchestrator import run_scan
    run_scan(
        target=target,
        output_dir=output_dir,
        skip_echidna=skip_echidna,
        skip_llm=skip_llm,
        echidna_timeout=timeout,
        severity_threshold=severity_threshold,
        output_format=output_format,
    )
