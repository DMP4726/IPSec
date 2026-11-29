#!/bin/bash
# ==================================================================
# LINUX KERNEL NATIVE IPSEC XFRM PROVISIONING (ip xfrm state & policy)
# ==================================================================
set -e
sysctl -w net.ipv4.ip_forward=1
ip xfrm state flush
ip xfrm policy flush

# Outbound & Inbound SAD (AES-256-GCM RFC 4106 + 64-bit Replay Window)
ip xfrm state add src 203.0.113.1 dst 203.0.113.6 \
    proto esp spi 0xc3b84e21 reqid 1 mode tunnel replay-window 64 \
    aead 'rfc4106(gcm(aes))' 0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2053414c54 128

ip xfrm state add src 203.0.113.6 dst 203.0.113.1 \
    proto esp spi 0xd4c95f32 reqid 1 mode tunnel replay-window 64 \
    aead 'rfc4106(gcm(aes))' 0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2053414c54 128

# Outbound & Inbound SPD Policies
ip xfrm policy add src 192.168.1.0/24 dst 192.168.2.0/24 dir out \
    tmpl src 203.0.113.1 dst 203.0.113.6 proto esp mode tunnel reqid 1

ip xfrm policy add src 192.168.2.0/24 dst 192.168.1.0/24 dir in \
    tmpl src 203.0.113.6 dst 203.0.113.1 proto esp mode tunnel reqid 1
