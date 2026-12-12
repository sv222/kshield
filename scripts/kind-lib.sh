lost_own_containers() {
    local before=$1 after=$2 container
    while IFS= read -r container; do
        case "$container" in
            kshield-*) ;;
            *) continue ;;
        esac
        grep -qxF -- "$container" <<<"$after" || echo "$container"
    done <<<"$before"
}
