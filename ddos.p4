/* -*- P4_16 -*- */
#include <core.p4>
#include <v1model.p4>

/*
 * TCC - Deteccao e Mitigacao de Ataques DDoS com P4
 * Arquivo: ddos.p4
 *
 * Versao com Count-Min Sketch (CMS) real, substituindo o contador
 * global simples da versao anterior.
 *
 * Estrutura do CMS:
 *  - d = 3 tabelas de registers (cms_reg_1, cms_reg_2, cms_reg_3)
 *  - w = 1024 posicoes por tabela (CMS_WIDTH)
 *  - 3 funcoes hash distintas (crc32, crc16, csum16) fazem o papel
 *    das d funcoes hash independentes do CMS classico
 *  - a frequencia estimada de um IP de origem e o MINIMO entre as
 *    3 leituras (propriedade central do Count-Min Sketch: reduz o
 *    impacto de colisoes de hash isoladas)
 *
 * IMPORTANTE: os registers do CMS precisam ser resetados periodicamente
 * (janela deslizante), senao os contadores so crescem e no fim
 * qualquer IP acaba sendo bloqueado. Use o script reset_cms.sh em
 * paralelo durante os testes (reseta a cada N segundos via
 * simple_switch_CLI).
 */

const bit<16> TYPE_IPV4  = 0x800;
const bit<32> CMS_WIDTH  = 1024;  // w: numero de posicoes por tabela de register
const bit<32> THRESHOLD  = 50;    // limite de pacotes por IP dentro da janela de reset

/*************************************************************************
*********************** H E A D E R S  *********************************
*************************************************************************/

typedef bit<9>  egressSpec_t;
typedef bit<48> macAddr_t;
typedef bit<32> ip4Addr_t;

header ethernet_t {
    macAddr_t dstAddr;
    macAddr_t srcAddr;
    bit<16>   etherType;
}

header ipv4_t {
    bit<4>    version;
    bit<4>    ihl;
    bit<8>    diffserv;
    bit<16>   totalLen;
    bit<16>   identification;
    bit<3>    flags;
    bit<13>   fragOffset;
    bit<8>    ttl;
    bit<8>    protocol;
    bit<16>   hdrChecksum;
    ip4Addr_t srcAddr;
    ip4Addr_t dstAddr;
}

struct metadata {
    bit<32> cms_idx1;
    bit<32> cms_idx2;
    bit<32> cms_idx3;
    bit<32> cms_min;
}

struct headers {
    ethernet_t ethernet;
    ipv4_t     ipv4;
}

/*************************************************************************
*********************** P A R S E R  ***********************************
*************************************************************************/

parser MyParser(packet_in packet,
                 out headers hdr,
                 inout metadata meta,
                 inout standard_metadata_t standard_metadata) {

    state start {
        transition parse_ethernet;
    }

    state parse_ethernet {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            TYPE_IPV4: parse_ipv4;
            default: accept;
        }
    }

    state parse_ipv4 {
        packet.extract(hdr.ipv4);
        transition accept;
    }
}

/*************************************************************************
************   C H E C K S U M   V E R I F I C A T I O N   *************
*************************************************************************/

control MyVerifyChecksum(inout headers hdr, inout metadata meta) {
    apply { }
}

/*************************************************************************
**************  I N G R E S S   P R O C E S S I N G   *******************
*************************************************************************/

// As 3 tabelas de registers do Count-Min Sketch (d = 3, w = CMS_WIDTH)
register<bit<32>>(CMS_WIDTH) cms_reg_1;
register<bit<32>>(CMS_WIDTH) cms_reg_2;
register<bit<32>>(CMS_WIDTH) cms_reg_3;

control MyIngress(inout headers hdr,
                   inout metadata meta,
                   inout standard_metadata_t standard_metadata) {

    action drop() {
        mark_to_drop(standard_metadata);
    }

    action ipv4_forward(macAddr_t dstAddr, egressSpec_t port) {
        standard_metadata.egress_spec = port;
        hdr.ethernet.srcAddr = hdr.ethernet.dstAddr;
        hdr.ethernet.dstAddr = dstAddr;
        hdr.ipv4.ttl = hdr.ipv4.ttl - 1;
    }

    table ipv4_lpm {
        key = {
            hdr.ipv4.dstAddr: lpm;
        }
        actions = {
            ipv4_forward;
            drop;
            NoAction;
        }
        size = 1024;
        default_action = NoAction();
    }

    // ---- Atualizacao do Count-Min Sketch (Algoritmo 1 do TCC) ----
    action cms_update() {
        bit<32> c1;
        bit<32> c2;
        bit<32> c3;

        // 3 hashes distintos do IP de origem -> 3 indices independentes
        hash(meta.cms_idx1, HashAlgorithm.crc32,  (bit<32>)0, { hdr.ipv4.srcAddr }, CMS_WIDTH);
        hash(meta.cms_idx2, HashAlgorithm.crc16,  (bit<32>)0, { hdr.ipv4.srcAddr }, CMS_WIDTH);
        hash(meta.cms_idx3, HashAlgorithm.csum16, (bit<32>)0, { hdr.ipv4.srcAddr }, CMS_WIDTH);

        cms_reg_1.read(c1, meta.cms_idx1);
        cms_reg_2.read(c2, meta.cms_idx2);
        cms_reg_3.read(c3, meta.cms_idx3);

        c1 = c1 + 1;
        c2 = c2 + 1;
        c3 = c3 + 1;

        cms_reg_1.write(meta.cms_idx1, c1);
        cms_reg_2.write(meta.cms_idx2, c2);
        cms_reg_3.write(meta.cms_idx3, c3);

        // ---- Consulta e decisao (Algoritmo 2 do TCC): minimo das 3 tabelas ----
        meta.cms_min = c1;
        if (c2 < meta.cms_min) { meta.cms_min = c2; }
        if (c3 < meta.cms_min) { meta.cms_min = c3; }
    }

    apply {
        if (hdr.ipv4.isValid()) {
            cms_update();

            if (meta.cms_min > THRESHOLD) {
                drop();
            } else {
                ipv4_lpm.apply();
            }
        }
    }
}

/*************************************************************************
****************  E G R E S S   P R O C E S S I N G   *******************
*************************************************************************/

control MyEgress(inout headers hdr,
                  inout metadata meta,
                  inout standard_metadata_t standard_metadata) {
    apply { }
}

/*************************************************************************
*************   C H E C K S U M    C O M P U T A T I O N   **************
*************************************************************************/

control MyComputeChecksum(inout headers hdr, inout metadata meta) {
    apply {
        update_checksum(
            hdr.ipv4.isValid(),
            { hdr.ipv4.version, hdr.ipv4.ihl, hdr.ipv4.diffserv,
              hdr.ipv4.totalLen, hdr.ipv4.identification, hdr.ipv4.flags,
              hdr.ipv4.fragOffset, hdr.ipv4.ttl, hdr.ipv4.protocol,
              hdr.ipv4.srcAddr, hdr.ipv4.dstAddr },
            hdr.ipv4.hdrChecksum,
            HashAlgorithm.csum16
        );
    }
}

/*************************************************************************
***********************  D E P A R S E R  *******************************
*************************************************************************/

control MyDeparser(packet_out packet, in headers hdr) {
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.ipv4);
    }
}

/*************************************************************************
***********************  S W I T C H  ************************************
*************************************************************************/

V1Switch(
    MyParser(),
    MyVerifyChecksum(),
    MyIngress(),
    MyEgress(),
    MyComputeChecksum(),
    MyDeparser()
) main;
