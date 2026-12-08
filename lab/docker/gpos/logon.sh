#!/bin/sh
echo "logon script ran as $(id -un) in $HOME at $(date)" > "$HOME/logon-ran"
