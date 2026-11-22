#!/bin/zsh
# Runs AttestProbe.app in three contexts and prints what each reported:
#
#   shell   the executable started straight from this shell
#   app     the bundle opened through Launch Services, as a user's app is
#   agent   the executable started by launchd as a per-user agent, as caykd is
#
#   ./run.sh [--attest] [shell|app|agent ...]
#
# --attest goes past key generation: it asks Apple's servers for an attestation and makes one
# assertion. The agent is loaded into the user's launchd domain and removed again afterwards.
set -uo pipefail

here=${0:A:h}
out=$here/build
app=$out/AttestProbe.app
binary=$app/Contents/MacOS/AttestProbe
label=org.theta44.cayk.attestprobe.agent
domain=gui/$(id -u)

flags=()
contexts=()
for argument in "$@"; do
    case $argument in
        --attest) flags+=(--attest) ;;
        *) contexts+=($argument) ;;
    esac
done
(( $#contexts )) || contexts=(shell app agent)

# Waits for the probe's last line, which a killed process never writes.
wait_for() {
    local file=$1 tries=0
    until grep -q '^done:' $file 2>/dev/null; do
        (( tries++ >= 140 )) && { echo "no result after 70 seconds" >> $file; return 1; }
        sleep 0.5
    done
}

for context in $contexts; do
    log=$out/$context.log
    rm -f $log
    echo "== $context"
    case $context in
        shell)
            $binary shell $flags > $log 2>&1
            echo "exit status: $?" >> $log
            ;;
        app)
            open -n -W --stdout $log --stderr $log $app --args app $flags
            echo "open status: $?" >> $log
            ;;
        agent)
            plist=$out/$label.plist
            {
                print '<?xml version="1.0" encoding="UTF-8"?>'
                print '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">'
                print '<plist version="1.0"><dict>'
                print "<key>Label</key><string>$label</string>"
                print "<key>ProgramArguments</key><array><string>$binary</string><string>agent</string>"
                for flag in $flags; do print "<string>$flag</string>"; done
                print '</array>'
                print '<key>RunAtLoad</key><true/>'
                print '<key>ProcessType</key><string>Interactive</string>'
                print "<key>StandardOutPath</key><string>$log</string>"
                print "<key>StandardErrorPath</key><string>$log</string>"
                print '</dict></plist>'
            } > $plist
            launchctl bootout $domain/$label 2>/dev/null
            if launchctl bootstrap $domain $plist; then
                wait_for $log
                launchctl print $domain/$label 2>/dev/null |
                    grep -E 'last exit code|last terminating signal|state =' >> $log
                launchctl bootout $domain/$label 2>/dev/null
            else
                echo "launchctl bootstrap failed" >> $log
            fi
            ;;
        *)
            echo "unknown context $context" > $log
            ;;
    esac
    cat $log
done
