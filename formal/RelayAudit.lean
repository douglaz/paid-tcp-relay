import Lean
import RelayFormal

/-!
# Axiom audit

`audit_axioms` walks every constant compiled from a `RelayFormal` module, the root included, so a new
theorem cannot be left out by forgetting to list it. It is a library of its own because it can only
see modules that are already compiled. The build fails if any of them is an axiom or depends on an
axiom other than `propext`, `Classical.choice` and `Quot.sound`; `sorry` (`sorryAx`) and
`native_decide` both show up as such a dependency. The `#print axioms` lines below are the
per-theorem record.
-/

open Lean Elab Command

namespace RelayAudit

/-- The standard axioms of Lean 4. -/
def allowed : List Name := [``propext, ``Classical.choice, ``Quot.sound]

/-- Every constant compiled from this package. -/
def packageConstants (env : Environment) : List (Name × ConstantInfo) :=
  (env.header.moduleNames.zip env.header.moduleData).toList.flatMap fun (module, data) =>
    if (`RelayFormal).isPrefixOf module then (data.constNames.zip data.constants).toList else []

elab "audit_axioms" : command => do
  let env ← getEnv
  let constants := packageConstants env
  let theorems := constants.countP fun (_, info) => info matches .thmInfo _
  if theorems == 0 then throwError "the audit saw no theorem"
  unless env.header.moduleNames.contains `RelayFormal do throwError "the audit did not see the root module"
  for (name, info) in constants do
    if info matches .axiomInfo _ then throwError "axiom declared in the package: {name}"
    for ax in ← collectAxioms name do
      unless allowed.contains ax do throwError "{name} depends on the axiom {ax}"
  logInfo m!"axiom audit passed: {theorems} theorems among {constants.length} constants"

audit_axioms

end RelayAudit

#print axioms RelayFormal.Destination.Cidr.has_iff_range
#print axioms RelayFormal.Destination.global4_false_of_row
#print axioms RelayFormal.Destination.forbidden_ipv4_class_refused
#print axioms RelayFormal.Destination.metadata_endpoint_refused
#print axioms RelayFormal.Destination.global6_false_of_not_gua
#print axioms RelayFormal.Destination.global6_false_of_row
#print axioms RelayFormal.Destination.forbidden_ipv6_class_refused
#print axioms RelayFormal.Destination.encapsulation_never_global
#print axioms RelayFormal.Destination.ssrf_encapsulated_ipv4_ineligible
#print axioms RelayFormal.Destination.ssrf_encapsulated_ipv4_refused
#print axioms RelayFormal.Destination.ssrf_encapsulated_class_refused
#print axioms RelayFormal.Destination.ssrf_encapsulated_self_refused
#print axioms RelayFormal.Destination.strict_policy_refuses_all_encapsulation
#print axioms RelayFormal.Destination.nat64_judged_by_embedded_ipv4
#print axioms RelayFormal.Destination.translated_prefix_judged_by_embedded_ipv4
#print axioms RelayFormal.Destination.embedding_prefix_refused_outright
#print axioms RelayFormal.Destination.admitted_address_sound
#print axioms RelayFormal.Destination.admitAddr_eq
#print axioms RelayFormal.Destination.listed_endpoint_refused
#print axioms RelayFormal.Destination.stale_inventory_fails_closed
#print axioms RelayFormal.Destination.options_only_refuse
#print axioms RelayFormal.Destination.environment_exclusion_covers_every_port
#print axioms RelayFormal.Destination.uncovered_port_refused
#print axioms RelayFormal.Destination.dns_any_forbidden_answer_refused
#print axioms RelayFormal.Destination.first_covered_answer_dialed
#print axioms RelayFormal.Destination.uncovered_answers_refused
#print axioms RelayFormal.Destination.no_forbidden_ipv4_behind_ipv6
#print axioms RelayFormal.Destination.dialed_address_was_checked
#print axioms RelayFormal.Destination.registry_only_admits_every_nat64_wrapping
#print axioms RelayFormal.Destination.registry_only_admits_forbidden_classes
#print axioms RelayFormal.Destination.registry_only_admits_public_metadata_endpoint
#print axioms RelayFormal.Destination.longestMatch_mem
#print axioms RelayFormal.Destination.registry_refusals_kept
#print axioms RelayFormal.Destination.Cidr.has_of_inside
#print axioms RelayFormal.Destination.registry_rows_refused
#print axioms RelayFormal.Destination.refusal_fixture_refused
#print axioms RelayFormal.Destination.public_controls_admitted
#print axioms RelayFormal.Destination.unlisted_nat64_prefix_admits_private
#print axioms RelayFormal.Pacing.countP_mono_imp
#print axioms RelayFormal.Pacing.inv_init
#print axioms RelayFormal.Pacing.times_cons
#print axioms RelayFormal.Pacing.inv_step
#print axioms RelayFormal.Pacing.reach_inv
#print axioms RelayFormal.Pacing.paced_spacing
#print axioms RelayFormal.Pacing.paced_window
#print axioms RelayFormal.Pacing.countP_split
#print axioms RelayFormal.Pacing.paced_span
#print axioms RelayFormal.Pacing.per_host_pacing_port_uniform
#print axioms RelayFormal.Pacing.admission_ignores_port
#print axioms RelayFormal.Pacing.nodup_subset_length
#print axioms RelayFormal.Pacing.port_sweep_bound
#print axioms RelayFormal.Pacing.full_port_sweep_exceeds_327_windows
#print axioms RelayFormal.Pacing.spaced_span
#print axioms RelayFormal.Pacing.port_sweep_takes_time
#print axioms RelayFormal.Pacing.port_choice_is_irrelevant
#print axioms RelayFormal.Pacing.sweep_at_spacing_admitted
#print axioms RelayFormal.Pacing.port_sweep_cap_exact
#print axioms RelayFormal.Pacing.published_port_sweep_cap
#print axioms RelayFormal.Pacing.distinct_keys_admit_burst
#print axioms RelayFormal.Pacing.port_keyed_pacing_admits_instant_sweep
#print axioms RelayFormal.Pacing.pass_keyed_pacing_multiplies
#print axioms RelayFormal.Pacing.name_keyed_pacing_multiplies
#print axioms RelayFormal.Pacing.fixedRun_fills_bucket
#print axioms RelayFormal.Pacing.fixed_window_admits_double_cap
#print axioms RelayFormal.Pacing.fixed_window_admits_400_dials_in_900s
#print axioms RelayFormal.Pacing.times_target
#print axioms RelayFormal.Pacing.times_filter
#print axioms RelayFormal.Pacing.shared_refines_pacing
#print axioms RelayFormal.Pacing.pass_host_spacing
#print axioms RelayFormal.Pacing.pass_host_window
#print axioms RelayFormal.Pacing.pass_port_sweep_bound
#print axioms RelayFormal.Pacing.shared_inv
#print axioms RelayFormal.Pacing.count_agrees
#print axioms RelayFormal.Pacing.budget_agrees
#print axioms RelayFormal.Pacing.reserve_is_kept
#print axioms RelayFormal.Pacing.sum_le_sum
#print axioms RelayFormal.Pacing.sum_lt_of_mem
#print axioms RelayFormal.Pacing.address_window_by_pass
#print axioms RelayFormal.Pacing.address_window
#print axioms RelayFormal.Pacing.dialers_nodup
#print axioms RelayFormal.Pacing.address_window_dialers
#print axioms RelayFormal.Pacing.fourNames_length
#print axioms RelayFormal.Pacing.fourNames_mem
#print axioms RelayFormal.Pacing.fourNames_budget
#print axioms RelayFormal.Pacing.start_admitted
#print axioms RelayFormal.Pacing.four_names_run
#print axioms RelayFormal.Pacing.fourNames_seen
#print axioms RelayFormal.Pacing.ceiling_without_reserve_locks_out
#print axioms RelayFormal.Pacing.published_ceiling_needs_the_reserve
#print axioms RelayFormal.Auth.namesServed_iff
#print axioms RelayFormal.Auth.mem_of_named
#print axioms RelayFormal.Auth.accepted_auth_binds
#print axioms RelayFormal.Auth.mismatched_challenge_rejected
#print axioms RelayFormal.Auth.mismatched_destination_rejected
#print axioms RelayFormal.Auth.expired_auth_rejected
#print axioms RelayFormal.Auth.no_cross_session_replay
#print axioms RelayFormal.Auth.altered_event_rejected_or_collision
#print axioms RelayFormal.Auth.accepted_auth_was_signed_by_holder
#print axioms RelayFormal.Auth.originIn_iff
#print axioms RelayFormal.Auth.sameOrigin_iff
#print axioms RelayFormal.Auth.honest_auth_accepted
#print axioms RelayFormal.Auth.v2_client_answer_useless_elsewhere
#print axioms RelayFormal.Auth.trusting_supplied_id_is_universal_forgery
#print axioms RelayFormal.Auth.repeated_challenge_tag_replays
#print axioms RelayFormal.Auth.controlBody_isControl
#print axioms RelayFormal.Auth.four_names_fit
#print axioms RelayFormal.Auth.accepted_control_binds
#print axioms RelayFormal.Auth.control_event_never_authenticates
#print axioms RelayFormal.Auth.control_text_never_authenticates
#print axioms RelayFormal.Auth.auth_never_controls
#print axioms RelayFormal.Auth.control_event_useless_elsewhere
#print axioms RelayFormal.Auth.honest_control_accepted
#print axioms RelayFormal.Session.check_ok_iff
#print axioms RelayFormal.Session.auth_failure_reveals_nothing
#print axioms RelayFormal.Session.Accepted.mono
#print axioms RelayFormal.Session.Inv.bounds
#print axioms RelayFormal.Session.terminate_quiet
#print axioms RelayFormal.Session.dials_append
#print axioms RelayFormal.Session.oks_append
#print axioms RelayFormal.Session.datas_append
#print axioms RelayFormal.Session.inv_handle
#print axioms RelayFormal.Session.reach_inv
#print axioms RelayFormal.Session.mem_terminate_not_effect
#print axioms RelayFormal.Session.no_dial_before_auth_accepted
#print axioms RelayFormal.Session.no_byte_before_ok
#print axioms RelayFormal.Session.queued_dial_rechecks_every_answer
#print axioms RelayFormal.Session.completed_dial_opened_or_dropped
#print axioms RelayFormal.Session.ok_only_after_dial
#print axioms RelayFormal.Session.at_most_one_dial_and_ok
#print axioms RelayFormal.Session.challenge_is_single_use
#print axioms RelayFormal.Session.closed_is_terminal
#print axioms RelayFormal.Session.refusal_closes_with_code
#print axioms RelayFormal.Session.early_client_data_closes_1002
#print axioms RelayFormal.Session.dialed_address_meets_dst4
#print axioms RelayFormal.Session.v2_dial_respects_options
#print axioms RelayFormal.Session.v1_step_ignores_options
#print axioms RelayFormal.Session.v2_no_effect_without_live_pass
#print axioms RelayFormal.Session.v2_expiry_terminates
#print axioms RelayFormal.Session.revocation_terminates
#print axioms RelayFormal.Session.v2_deadlines_enforced
#print axioms RelayFormal.Session.open_is_reachable
#print axioms RelayFormal.Session.options_refuse_under_v2_only
#print axioms RelayFormal.Session.v1_forwards_after_expiry
#print axioms RelayFormal.Session.v1_unauthenticated_occupancy_unbounded
#print axioms RelayFormal.Session.pass_does_not_bound_bytes
#print axioms RelayFormal.Session.quiet_open_connection_kept
#print axioms RelayFormal.OriginBinding.clientAnswer_follows_wir5
#print axioms RelayFormal.OriginBinding.v1_updated_client_never_signs_cross_relay
#print axioms RelayFormal.OriginBinding.v1_honest_relay_rejects_foreign_origin
#print axioms RelayFormal.OriginBinding.accepted_body_was_for_this_relay
#print axioms RelayFormal.OriginBinding.accepted_auth_came_from_holders_connection
#print axioms RelayFormal.OriginBinding.v1_no_cross_relay_theft
#print axioms RelayFormal.OriginBinding.v1_legacy_client_remains_vulnerable
#print axioms RelayFormal.OriginBinding.checksum_holder_compliant
#print axioms RelayFormal.OriginBinding.checksum_has_collisions
#print axioms RelayFormal.OriginBinding.altered_event_rejected_under_checksum
#print axioms RelayFormal.OriginBinding.accepted_auth_is_holders_under_checksum
#print axioms RelayFormal.OriginBinding.no_cross_relay_theft_under_checksum
#print axioms RelayFormal.OriginBinding.relayed_challenge_fixture
#print axioms RelayFormal.Credit.inv_step
#print axioms RelayFormal.Credit.run_inv
#print axioms RelayFormal.Credit.balance_never_negative
#print axioms RelayFormal.Credit.paid_eq_balance_plus_consumed
#print axioms RelayFormal.Credit.forwarded_frames_fully_paid
#print axioms RelayFormal.Credit.zero_balance_forwards_nothing
#print axioms RelayFormal.Credit.exhausted_account_stays_closed
#print axioms RelayFormal.Credit.negative_cost_refused
#print axioms RelayFormal.Credit.settlement_is_idempotent
#print axioms RelayFormal.Credit.wrapping_cost_allows_free_traffic
#print axioms RelayFormal.Credit.checked_cost_exact
#print axioms RelayFormal.Credit.counters_fit_when_payments_fit
#print axioms RelayFormal.Credit.check_then_debit_overdraws
#print axioms RelayFormal.Credit.metered_run_example
