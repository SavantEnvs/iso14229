// Client-response harness: a UDSClient sends a canned request (selected by the first input byte) over
// the ISO-TP mock; the remaining input bytes are delivered back as the server's response. The client
// polls (ValidateServerResponse / HandleServerResponse) and the Unpack*Response functions then run.
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "iso14229.h"

static uint32_t g_now_ms = 0;
uint32_t UDSMillis(void) { return g_now_ms; }

static int cfn(UDSClient_t *client, UDSEvent_t evt, void *ev_data) {
    (void)client; (void)evt; (void)ev_data;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) return -1; // need a request selector and at least one response byte
    ISOTPMockArgs_t cargs = {.sa_phys = 0x7E8, .ta_phys = 0x7E0, .sa_func = UDS_TP_NOOP_ADDR, .ta_func = 0x7DF};
    ISOTPMockArgs_t sargs = {.sa_phys = 0x7E0, .ta_phys = 0x7E8, .sa_func = 0x7DF, .ta_func = UDS_TP_NOOP_ADDR};
    UDSClient_t client;
    static uint8_t srv_buf[UDS_TP_MTU];
    g_now_ms = 0;
    UDSClientInit(&client);
    client.fn = cfn;
    client.tp = ISOTPMockNew("client", &cargs);
    UDSTp_t *srv = ISOTPMockNew("server", &sargs);

    static const uint8_t reqs[4][16] = {
        {0x22, 0xF1, 0x90, 0xF1, 0x91},
        {0x27, 0x01},
        {0x34, 0x00, 0x44, 0, 0, 0, 0, 0, 0, 0x10, 0},
        {0x31, 0x01, 0xFF, 0x00},
    };
    static const uint16_t reqlen[4] = {5, 2, 11, 4};
    unsigned sel = data[0] & 3;
    UDSSendBytes(&client, reqs[sel], reqlen[sel]);

    UDSSDU_t info = {.A_Mtype = UDS_A_MTYPE_DIAG, .A_SA = 0x7E0, .A_TA = 0x7E8,
                     .A_TA_Type = UDS_A_TA_TYPE_PHYSICAL, .A_AE = 0};
    UDSTpSend(srv, data + 1, size - 1 > UDS_TP_MTU ? UDS_TP_MTU : size - 1, &info);
    for (int i = 0; i < 20; i++) {
        g_now_ms += 5;
        UDSClientPoll(&client);
        size_t rl = 0;
        UDSTpRecv(srv, srv_buf, sizeof(srv_buf), &rl, NULL);
    }

    uint8_t b1[64], b2[64];
    UDSRDBIVar_t vars[2] = {{.did = 0xF190, .len = sizeof(b1), .data = b1, .UnpackFn = NULL},
                            {.did = 0xF191, .len = sizeof(b2), .data = b2, .UnpackFn = memcpy}};
    UDSUnpackRDBIResponse(&client, vars, 2);
    struct SecurityAccessResponse sa;
    UDSUnpackSecurityAccessResponse(&client, &sa);
    struct RequestDownloadResponse rd;
    UDSUnpackRequestDownloadResponse(&client, &rd);
    struct RoutineControlResponse rc;
    UDSUnpackRoutineControlResponse(&client, &rc);

    ISOTPMockFree(srv);
    ISOTPMockFree(client.tp);
    return 0;
}
