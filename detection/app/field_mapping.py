"""
Maps standard Sigma taxonomy field names (the ones used in virtually every
public Sigma rule, e.g. from SigmaHQ: https://github.com/SigmaHQ/sigma) to
the field names used in our own canonical schema (normalization/app/ecs_schema.py).

This is the ONLY place that needs to change if the canonical schema's field
names change. It's also what lets us use community Sigma rules unmodified -
we don't rewrite rules to match our schema, we translate at conversion time.

Fields not listed here pass through unchanged. If a rule uses a Windows/Sysmon
field we don't capture yet (e.g. "IntegrityLevel"), the rule will compile but
won't match anything meaningful - check FIELD_MAPPING against ecs_schema.py's
NormalizedEvent whenever you add rules that reference new fields.
"""

from sigma.processing.pipeline import ProcessingPipeline, ProcessingItem
from sigma.processing.transformations import FieldMappingTransformation

FIELD_MAPPING = {
    "Image": "process_name.keyword",
    "CommandLine": "process_command_line.keyword",
    "ParentImage": "parent_process_name.keyword",
    "ParentCommandLine": "parent_process_command_line.keyword",
    "User": "user_name.keyword",
    "Computer": "host_name.keyword",
    "SourceIp": "source_ip.keyword",
    "DestinationIp": "destination_ip.keyword",
    "DestinationPort": "destination_port",          # numeric - no .keyword
    "Protocol": "protocol.keyword",
    "TargetFilename": "file_path.keyword",
    "Hashes": "file_hash_sha256.keyword",
}


def get_pipeline() -> ProcessingPipeline:
    return ProcessingPipeline(
        name="soc-platform-field-mapping",
        items=[ProcessingItem(transformation=FieldMappingTransformation(FIELD_MAPPING))],
    )
