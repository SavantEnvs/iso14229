// Direct-SDU server harness: the input is a sequence of [len][bytes] frames; each frame is sent as one
// UDS request (first byte = SID) from a mock tester to a UDSServer, which is then polled.
// Handlers return a positive response and fill the response args from constants, so only the
// request bytes steer the server. State (session, security, transfer) persists within one input only.
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "iso14229.h"

static uint32_t g_now_ms = 0;
uint32_t UDSMillis(void) { return g_now_ms; }

static const uint8_t kData[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

static UDSErr_t fn(UDSServer_t *srv, UDSEvent_t ev, void *arg) {
    switch (ev) {
    case UDS_EVT_DiagSessCtrl: {
        UDSDiagSessCtrlArgs_t *r = (UDSDiagSessCtrlArgs_t *)arg;
        r->p2_ms = 50;
        r->p2_star_ms = 2000;
        break;
    }
    case UDS_EVT_EcuReset: {
        UDSECUResetArgs_t *r = (UDSECUResetArgs_t *)arg;
        r->powerDownTimeMillis = 100;
        break;
    }
    case UDS_EVT_ReadDataByIdent:
        ((UDSRDBIArgs_t *)arg)->copy(srv, kData, sizeof(kData));
        break;
    case UDS_EVT_ReadMemByAddr:
        ((UDSReadMemByAddrArgs_t *)arg)->copy(srv, kData, sizeof(kData));
        break;
    case UDS_EVT_SecAccessRequestSeed:
        ((UDSSecAccessRequestSeedArgs_t *)arg)->copySeed(srv, kData, 4);
        break;
    case UDS_EVT_RoutineCtrl:
        ((UDSRoutineCtrlArgs_t *)arg)->copyStatusRecord(srv, kData, 4);
        break;
    case UDS_EVT_RequestDownload:
        ((UDSRequestDownloadArgs_t *)arg)->maxNumberOfBlockLength = 64;
        break;
    case UDS_EVT_RequestUpload:
        ((UDSRequestUploadArgs_t *)arg)->maxNumberOfBlockLength = 64;
        break;
    case UDS_EVT_TransferData:
        ((UDSTransferDataArgs_t *)arg)->copyResponse(srv, kData, 4);
        break;
    case UDS_EVT_RequestTransferExit:
        ((UDSRequestTransferExitArgs_t *)arg)->copyResponse(srv, kData, 4);
        break;
    case UDS_EVT_RequestFileTransfer:
        ((UDSRequestFileTransferArgs_t *)arg)->maxNumberOfBlockLength = 64;
        break;
    case UDS_EVT_Custom:
        ((UDSCustomArgs_t *)arg)->copyResponse(srv, kData, 4);
        break;
    default:
        break;
    }
    return UDS_PositiveResponse;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static uint8_t client_buf[UDS_TP_MTU];
    UDSServer_t srv;
    ISOTPMockArgs_t sargs = {.sa_phys = 0x7E0, .ta_phys = 0x7E8, .sa_func = 0x7DF, .ta_func = UDS_TP_NOOP_ADDR};
    ISOTPMockArgs_t cargs = {.sa_phys = 0x7E8, .ta_phys = 0x7E0, .sa_func = UDS_TP_NOOP_ADDR, .ta_func = 0x7DF};
    g_now_ms = 0;
    UDSServerInit(&srv);
    srv.fn = fn;
    srv.tp = ISOTPMockNew("server", &sargs);
    UDSTp_t *client = ISOTPMockNew("client", &cargs);

    size_t pos = 0;
    for (int step = 0; step < 16 && pos < size; step++) {
        size_t len = data[pos++];
        if (len > size - pos) len = size - pos;
        if (len == 0) continue;
        UDSSDU_t info = {.A_Mtype = UDS_A_MTYPE_DIAG,
                         .A_SA = 0x7E8,
                         .A_TA = 0x7E0,
                         .A_TA_Type = UDS_A_TA_TYPE_PHYSICAL,
                         .A_AE = 0};
        UDSTpSend(client, data + pos, len, &info);
        pos += len;
        for (int i = 0; i < 8; i++) {
            g_now_ms += 5;
            UDSServerPoll(&srv);
            size_t rl = 0;
            UDSTpRecv(client, client_buf, sizeof(client_buf), &rl, NULL);
        }
        // let timers (S3, P2*, pending reset) run on some steps
        if (step % 4 == 3) {
            g_now_ms += 6000;
            UDSServerPoll(&srv);
        }
    }
    ISOTPMockFree(client);
    ISOTPMockFree(srv.tp);
    return 0;
}
