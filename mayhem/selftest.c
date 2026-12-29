// Known-answer tests: raw UDS requests through a real UDSServer over the ISO-TP mock transport.
#include <stdio.h>
#include <string.h>
#include "iso14229.h"

static uint32_t g_now = 0;
uint32_t UDSMillis(void) { return g_now; }

static UDSErr_t fn(UDSServer_t *srv, UDSEvent_t ev, void *arg) {
    switch (ev) {
    case UDS_EVT_ReadDataByIdent: {
        UDSRDBIArgs_t *r = arg;
        if (r->dataId == 0xF190) {
            static const uint8_t v[] = {'A', 'B', 'C'};
            return r->copy(srv, v, sizeof(v));
        }
        return UDS_NRC_RequestOutOfRange;
    }
    case UDS_EVT_DiagSessCtrl: {
        UDSDiagSessCtrlArgs_t *r = arg;
        r->p2_ms = 50;
        r->p2_star_ms = 2000;
        return UDS_PositiveResponse;
    }
    case UDS_EVT_Custom:
        return UDS_NRC_ServiceNotSupported;
    default:
        return UDS_PositiveResponse;
    }
}

static UDSServer_t srv;
static UDSTp_t *cl;
static int passed, failed;

static void expect(const char *name, const uint8_t *req, size_t n, const uint8_t *exp, size_t en) {
    uint8_t buf[UDS_TP_MTU];
    size_t rl = 0;
    UDSSDU_t info = {.A_Mtype = UDS_A_MTYPE_DIAG, .A_SA = 0x7E8, .A_TA = 0x7E0,
                     .A_TA_Type = UDS_A_TA_TYPE_PHYSICAL};
    UDSTpSend(cl, req, n, &info);
    for (int i = 0; i < 20 && rl == 0; i++) {
        g_now += 5;
        UDSServerPoll(&srv);
        UDSTpRecv(cl, buf, sizeof(buf), &rl, NULL);
    }
    if (rl == en && memcmp(buf, exp, en) == 0) {
        passed++;
        printf("PASS %s\n", name);
    } else {
        failed++;
        printf("FAIL %s: got %zu bytes:", name, rl);
        for (size_t i = 0; i < rl; i++) printf(" %02X", buf[i]);
        printf("\n");
    }
}

#define T(name, req, exp) expect(name, req, sizeof(req), exp, sizeof(exp))

int main(void) {
    ISOTPMockArgs_t sa = {.sa_phys = 0x7E0, .ta_phys = 0x7E8, .sa_func = 0x7DF, .ta_func = UDS_TP_NOOP_ADDR};
    ISOTPMockArgs_t ca = {.sa_phys = 0x7E8, .ta_phys = 0x7E0, .sa_func = UDS_TP_NOOP_ADDR, .ta_func = 0x7DF};
    UDSServerInit(&srv);
    srv.fn = fn;
    srv.tp = ISOTPMockNew("server", &sa);
    cl = ISOTPMockNew("client", &ca);

    { const uint8_t q[] = {0x3E, 0x00}, e[] = {0x7E, 0x00}; T("tester present", q, e); }
    { const uint8_t q[] = {0x22, 0xF1, 0x90}, e[] = {0x62, 0xF1, 0x90, 'A', 'B', 'C'}; T("rdbi F190", q, e); }
    { const uint8_t q[] = {0x22, 0x12, 0x34}, e[] = {0x7F, 0x22, 0x31}; T("rdbi unknown did", q, e); }
    { const uint8_t q[] = {0xBB}, e[] = {0x7F, 0xBB, 0x11}; T("unknown service", q, e); }
    { const uint8_t q[] = {0x10, 0x03}, e[] = {0x50, 0x03, 0x00, 0x32, 0x00, 0xC8}; T("session ctrl", q, e); }
    { const uint8_t q[] = {0x10}, e[] = {0x7F, 0x10, 0x13}; T("session ctrl missing sub-function", q, e); }
    { const uint8_t q[] = {0x11, 0x01}, e[] = {0x51, 0x01}; T("ecu reset", q, e); }

    ISOTPMockFree(cl);
    ISOTPMockFree(srv.tp);
    printf("passed=%d failed=%d\n", passed, failed);
    return failed ? 1 : 0;
}
