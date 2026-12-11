#!/bin/sh
# Remove containers left behind by Sledge's Linux-target runner/builds.
docker ps -aq --filter label=sledge=1 | while read -r id; do
    [ -n "$id" ] && docker rm -f "$id"
done
echo "sledge containers removed"
