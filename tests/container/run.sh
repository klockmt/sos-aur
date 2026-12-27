#!/usr/bin/env bash
# Build the test image and run every scenario in a fresh, offline container.
#   run.sh [SCENARIO...]   DRY_RUN=1 prints the commands only.
#   JOBS=N containers run at once, default half the CPUs.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
readonly here
readonly image=sos-aur-test
# The slowest first, so that the others run beside them.
readonly scenarios=(
    real_archive_kinds real_archive_dangerous real_archive_install_script
    real_archive_hostile real_archive_remembered_content
    control_no_gate early_bad_last early_bad_first upgrade reject_after_build
    cached_build_hook_only cached_packagelist_check fresh_archive_check
    dependent_fresh dependent_upgrade_unversioned dependent_upgrade_versioned
    tty_prompt_interactive tty_prompt_accept tty_prompt_noconfirm
    tty_prompt_captured_call no_terminal failfast_aborts failfast_overridden
    real_reject_before_build real_upgrade real_reject_after_build
    real_cached_archive real_prompt_no real_prompt_yes real_prompt_archive
    real_noconfirm real_no_terminal real_check_error real_failfast
    real_chroot_refused real_makepkg_refused real_passthrough real_recursion
    real_enable real_release real_local_repo real_interrupt real_terminate
    real_hidden_archive real_typeahead_ignored real_typeahead_then_yes
    real_traur_tiers real_traur_failures real_traur_missing real_maintainer
    real_maintainer_not_admitted real_orphaned_and_recent real_rpc_down
    real_remembered_answer real_changed_evidence real_block_then_allow
    real_block_archive_then_allow real_check_command real_hostile_names
    real_real_traur real_real_traur_hook real_unlisted_script
    real_oversized_script real_disguised_files real_harmless_files
    real_unreadable_files real_second_scan_fails real_old_download_left
    real_media_polyglot real_srcinfo_payload
    real_severity_by_kind real_undecodable_script
    real_answer_across_updates real_answer_after_a_download
    isolation_proc_pipe isolation_background isolation_other_build
    isolation_home isolation_git isolation_recipe_files isolation_linked_archive
    isolation_keystrokes isolation_interrupt isolation_other_claim
    isolation_network isolation_kill_gate isolation_kill_paru
    build_c_program build_pacman_setup build_split build_git_version build_aur_dependency
    build_cached build_private_home build_shared_directories build_signed_source
    build_failing_recipe build_rustup_home build_version_stamp
    refuse_without_bwrap refuse_broken_bwrap refuse_signing
    refuse_without_pasta refuse_broken_pasta build_local_proxy
    origin_matching_hash origin_differing_hash origin_no_published_hash
    origin_unlisted_host origin_api_down origin_moved origin_srcinfo_mismatch
    after_install_attacks after_ordinary_packages_are_silent
    after_report_leaves_stdout_alone after_a_later_failure after_an_interrupt
    after_nothing_from_the_aur after_a_script_cannot_hide_its_work
    scan_quiet scan_listed_package scan_install_script scan_hook
    scan_altered_binary scan_ordinary_differences scan_setuid_added
    scan_gone_from_aur scan_recipe_turned scan_unowned scan_offline
    scan_interrupted paru_targets paru_devel_git paru_split paru_local
    paru_enabled paru_interrupted attack_adopted_orphan
    attack_written_by_the_build attack_foreign_patches attack_compiled_setup
    attack_accepted_package attack_accepted_file
)

# Scenarios whose recipes need a second machine to reach: lib.sh builds it, for
# which the container gets NET_ADMIN over its own network only.
readonly lan_scenarios=(
    isolation_network isolation_home build_git_version build_shared_directories
    real_remembered_answer real_old_download_left real_answer_after_a_download
    real_archive_remembered_content real_archive_install_script
    origin_matching_hash origin_differing_hash origin_no_published_hash
    origin_unlisted_host origin_api_down origin_moved origin_srcinfo_mismatch
    paru_devel_git attack_adopted_orphan attack_written_by_the_build
    attack_foreign_patches attack_compiled_setup attack_accepted_package
    attack_accepted_file
)

run() {
    if [[ ${DRY_RUN:-} == 1 ]]; then
        printf '%q ' "$@"
        echo
        return
    fi
    "$@"
}

run_scenario() {
    local name=$1 log
    # For bwrap to work as on a real host: a /proc that can be mounted again
    # (podman masks parts of its own) and no seccomp filter (podman's refuses
    # sethostname inside the sandbox).
    # pasta needs the tun device to make its interface.
    local options=(--network=none --device /dev/net/tun
        --security-opt 'unmask=/proc/*' --security-opt seccomp=unconfined)
    if [[ " ${lan_scenarios[*]} " == *" $name "* ]]; then
        options+=(--cap-add NET_ADMIN --env SOSAUR_LAN=1)
    fi
    local command=(podman run --rm "${options[@]}" --name "$image-$name"
        -v "$here:/tests:ro,z" "$image" bash /tests/scenarios.sh "$name")
    if [[ ${DRY_RUN:-} == 1 ]]; then
        run "${command[@]}"
        return
    fi
    log=$(mktemp)
    if "${command[@]}" >"$log" 2>&1; then
        echo "PASS $name"
        [[ ${VERBOSE:-} == 1 ]] && cat "$log"
        rm "$log"
        return 0
    fi
    echo "FAIL $name"
    cat "$log"
    rm "$log"
    return 1
}

job_limit() {
    local jobs=${JOBS:-$((($(nproc) + 1) / 2))}
    if [[ ! $jobs =~ ^[1-9][0-9]*$ ]]; then
        echo "JOBS=$jobs, expected a positive number" >&2
        return 1
    fi
    echo "$jobs"
}

# Jobs started in the background ignore Ctrl-C, so stop their containers.
stop_containers() {
    podman ps -q --filter "name=^$image-" | xargs -r podman kill >/dev/null
}

# Each scenario writes to its own file; a missing .ok file means it failed.
run_parallel() {
    local results=$1 jobs=$2 name
    shift 2
    for name in "$@"; do
        while (($(jobs -rp | wc -l) >= jobs)); do
            wait -n || true
        done
        { run_scenario "$name" && : >"$results/$name.ok"; } >"$results/$name.out" 2>&1 &
    done
    wait || true
}

# Prints in the order asked for, and fails if any scenario did.
report() {
    local results=$1 name failed=0
    shift
    for name in "$@"; do
        cat "$results/$name.out"
        [[ -e $results/$name.ok ]] || failed=$((failed + 1))
    done
    echo "$(($# - failed))/$# scenarios passed"
    ((failed == 0))
}

main() {
    local selected=("$@") name jobs results status=0
    ((${#selected[@]})) || selected=("${scenarios[@]}")
    jobs=$(job_limit) || return 1
    run podman build -q -t "$image" -f "$here/Containerfile" "$here/../.."
    run podman run --rm "$image" paru --version
    if [[ ${DRY_RUN:-} == 1 ]]; then
        for name in "${selected[@]}"; do run_scenario "$name"; done
        return
    fi
    results=$(mktemp -d)
    trap 'stop_containers; exit 130' INT TERM
    run_parallel "$results" "$jobs" "${selected[@]}"
    report "$results" "${selected[@]}" || status=1
    rm -r "$results"
    return "$status"
}

main "$@"
