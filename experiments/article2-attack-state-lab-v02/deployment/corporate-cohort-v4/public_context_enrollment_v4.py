"""Fresh source-epoch context metadata from public LDAP and signed registry.

Source activation/caller clocks and the original LDAP read remain the root
operator's external evidence. No private cohort role or source capability is
inferred. Persist BOTH returned public byte strings before using the enrollment.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import sys

import prospective_development_v4 as prospective
import public_context_v4 as context

LAB = Path(__file__).resolve().parents[2]
if str(LAB) not in sys.path: sys.path.insert(0, str(LAB))
import authz_context as authz


def build_public_context_enrollment(*, catalog_raw, expected_catalog_raw_sha256,
        API_registry, publication_receipt_sha256, source_bindings,
        enrollment_id, reference_clock_id, available_at_reference_epoch,
        valid_until_reference_epoch, source_authority_not_after_epoch):
    """Return enrollment_raw and public_IAM_basis_raw; no machine operations.

    Each source binding is exact family/epoch/scope plus the actual activation
    receipt and its completed reference time. This is external public metadata,
    not an assertion of a provider-verified live process. IAM roles are parsed
    again from the observed LDAP descriptions, not copied from old role fields.
    """
    need = prospective.need
    need(type(catalog_raw) is bytes and len(catalog_raw) <= 1024*1024 and
         prospective.pin(expected_catalog_raw_sha256) and hashlib.sha256(catalog_raw).hexdigest() == expected_catalog_raw_sha256,
         "original_public_IAM_catalog_pin_required")
    catalog = json.loads(catalog_raw)
    need(catalog["kind"] == "actual_public_LDAP_IAM_catalog_pending_fresh_source_enrollment_v4" and
         catalog["active_context_enrollment_created"] is False and catalog["native_IAM_subjects"] == [],
         "actual_public_LDAP_catalog_not_private_roles_required")
    need(type(API_registry) is authz.AuthorizationRegistry, "genuine_signed_public_API_registry_required")
    subjects = [dict(row) for row in API_registry.subjects.values()]
    order = lambda rows: sorted(rows, key=lambda row: (row["kind"], row["identifier"]))
    need(context.canonical(order(subjects)) == context.canonical(order(catalog["observed_public_registry_subjects"])),
         "renewal_must_preserve_exact_observed_public_subjects")
    need(prospective.pin(publication_receipt_sha256) and prospective.pin(catalog["source_read_receipt_sha256_raw"]),
         "actual_public_LDAP_and_publication_receipts_required")
    entries = catalog["observed_LDAP_entries"]
    need(type(entries) is list and len({row["uid"] for row in entries}) == len(entries), "unique_observed_public_LDAP_entries_required")
    by_uid = {row["uid"]: row for row in entries}
    need(all(s["kind"] == "ldap_principal" and s["identifier"] in by_uid for s in subjects),
         "exact_public_LDAP_registry_identity_inventory_required")
    times = (available_at_reference_epoch, valid_until_reference_epoch, source_authority_not_after_epoch)
    need(all(context.epoch(t) for t in times) and API_registry.issued_epoch <= times[0] < times[1] <= times[2],
         "fresh_public_context_reference_horizon_required")
    ticket_ends = [t["valid_until_epoch"] for t in API_registry.tickets if t["status"] == "approved"]
    need(ticket_ends and valid_until_reference_epoch <= min(ticket_ends), "context_horizon_exceeds_signed_authority")
    basis = {"kind": "public_LDAP_and_renewed_registry_context_basis_v4", "catalog_raw_sha256": expected_catalog_raw_sha256,
             "actual_public_LDAP_read_receipt_sha256": catalog["source_read_receipt_sha256_raw"],
             "signed_API_registry_raw_sha256": API_registry.registry_sha256,
             "publication_receipt_sha256": publication_receipt_sha256,
             "exact_public_subject_inventory_preserved": True,
             "business_roles_reparsed_from_observed_LDAP": True,
             "native_business_role_without_public_IAM_basis": None,
             "source_or_root_authority_authenticated_by_builder": False}
    basis_raw = context.canonical(basis)+b"\n"
    basis_sha = hashlib.sha256(basis_raw).hexdigest()
    iam = [prospective.public_IAM_subject_from_observed_LDAP(by_uid[s["identifier"]], s,
             registry_sha256=API_registry.registry_sha256, public_metadata_receipt_sha256=basis_sha) for s in subjects]
    need(type(source_bindings) is list and 0 < len(source_bindings) <= 4096, "bounded_actual_source_bindings_required")
    services = []
    for source in source_bindings:
        prospective.fields(source, ("source_family", "source_epoch", "target_scope_id", "activation_receipt_sha256",
                                    "activation_completed_reference_epoch"), "closed_actual_source_activation_binding_required")
        need(source["source_family"] in context.SERVICE_CLASSES and prospective.pin(source["activation_receipt_sha256"])
             and context.epoch(source["activation_completed_reference_epoch"])
             and source["activation_completed_reference_epoch"] <= available_at_reference_epoch,
             "source_context_cannot_precede_actual_source_activation")
        service, mechanism = context.SERVICE_CLASSES[source["source_family"]]
        services.append({"source_family": source["source_family"], "source_epoch": source["source_epoch"],
                         "target_scope_id": source["target_scope_id"], "service_class": service,
                         "authentication_mechanism": mechanism, "public_metadata_receipt_sha256": source["activation_receipt_sha256"]})
    enrollment = {"schema_version":4, "kind":context.KIND, "enrollment_id":enrollment_id,
                  "reference_clock_id":reference_clock_id, "available_at_reference_epoch":available_at_reference_epoch,
                  "valid_until_reference_epoch":valid_until_reference_epoch, "services":services, "IAM_subjects":iam}
    raw = context.canonical(enrollment)+b"\n"
    context.load_public_enrollment(raw, expected_raw_sha256=hashlib.sha256(raw).hexdigest())
    return {"enrollment_raw":raw, "public_IAM_basis_raw":basis_raw}
