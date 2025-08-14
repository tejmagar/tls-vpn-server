use std::net::Ipv4Addr;

use log::LevelFilter;
use tls_vpn::helpers::{FixedLengthBufferedReader, SimpleTcpReader};
use tls_vpn::nat::{Nat, NatConfig, PacketRxIdentifer};
use tls_vpn::stream::{Stream, TunStream};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

use tls_vpn::helpers::validate_packet;

async fn handle_client(client: TcpStream, nat: Nat, tun_stream: TunStream) {
    let reader_tun_stream = tun_stream.clone();
    let writer_tun_stream = tun_stream.clone();

    let (tcp_reader, mut tcp_writer) = client.into_split();

    let nat1 = nat.clone();
    let nat2 = nat.clone();

    tokio::spawn(async move {
        // This rx identifier is required only for multi client one server architecture. This example is
        // single client single server.
        let rx_identifier = PacketRxIdentifer::new_v4();
        let mut simple_tcp_reader = SimpleTcpReader::new(tcp_reader);
        let mut buffered_reader = FixedLengthBufferedReader::new(2000);

        loop {
            tls_vpn::logging::debug("Client ======> VPN Server =====> Destination server");
            let packet_len_buffer = buffered_reader
                .read(2, &mut simple_tcp_reader)
                .await
                .unwrap();

            let packet_length = u16::from_be_bytes([packet_len_buffer[0], packet_len_buffer[1]]);
            if packet_length == 0 {
                eprintln!("Closing connection.");
                return;
            }

            tls_vpn::logging::debug(format!("Packet length: {}", packet_length));
            let ip_packet = buffered_reader
                .read(packet_length as usize, &mut simple_tcp_reader)
                .await
                .unwrap();

            match nat1.route_target(&rx_identifier, ip_packet) {
                Ok(routable) => {
                    tls_vpn::logging::debug(format!(
                        "validated original: {}",
                        validate_packet(&ip_packet)
                    ));
                    tls_vpn::logging::debug(format!(
                        "validated routable: {}",
                        validate_packet(&routable)
                    ));

                    let _ = writer_tun_stream.write(&routable).await.unwrap();
                    tls_vpn::logging::debug(format!(
                        "Actual: {:?}",
                        Nat::packet_metadata(&ip_packet).unwrap()
                    ));
                    tls_vpn::logging::debug(format!(
                        "Routed as: {:?}",
                        Nat::packet_metadata(&routable).unwrap()
                    ));
                }
                Err(err) => {
                    tls_vpn::logging::debug(err);
                    continue;
                }
            }
        }
    });

    tokio::spawn(async move {
        loop {
            let mut packet_buffer = [0u8; 1500];
            let read_size = reader_tun_stream.read(&mut packet_buffer).await.unwrap();
            if read_size == 0 {
                return;
            }
            let reply_packet = &packet_buffer[..read_size];

            let reply_packet_metadata = match Nat::packet_metadata(&reply_packet) {
                Ok(metadata) => metadata,
                Err(error) => {
                    tls_vpn::logging::debug(error);
                    continue;
                }
            };

            let lookup_packet_metadata =
                match Nat::translated_lookup_metadata_from_reply_packet_metadata(
                    &reply_packet_metadata,
                ) {
                    Ok(metadata) => metadata,
                    Err(error) => {
                        tls_vpn::logging::debug(error);
                        continue;
                    }
                };

            tls_vpn::logging::debug(format!(
                "Lookup packet metadata key: {:?}",
                lookup_packet_metadata
            ));

            let routable_packet = match nat2.build_packet_from_translated_packet_metadata(
                &reply_packet_metadata,
                &lookup_packet_metadata,
                reply_packet,
            ) {
                Ok(packet) => packet,
                Err(error) => {
                    tls_vpn::logging::debug(error);
                    continue;
                }
            };

            tls_vpn::logging::debug(format!(
                "Validated original: {}",
                validate_packet(reply_packet)
            ));
            tls_vpn::logging::debug(format!(
                "validated after: {}",
                validate_packet(&routable_packet)
            ));

            let packet_len = routable_packet.len() as u16;

            tls_vpn::logging::debug("Destination server =====> VPN Server =====> Client");
            let packet_len_buffer = packet_len.to_be_bytes();
            let _ = tcp_writer.write_all(&packet_len_buffer).await;

            let _ = tcp_writer.write_all(&routable_packet).await;
            tls_vpn::logging::debug(format!(
                "Reply packet metadata: {:?}",
                reply_packet_metadata
            ));

            tls_vpn::logging::debug(format!(
                "Prepared for client {:?}",
                Nat::packet_metadata(&routable_packet).unwrap()
            ));
        }
    });

    let join_handlers = nat.clear_mapping_periodic().await;
    for handler in join_handlers {
        let _result = handler.await;
    }
}

#[tokio::main]
async fn main() {
    env_logger::builder()
        .filter_level(LevelFilter::Debug)
        .init();

    tls_vpn::logging::debug("You are seeing this messsage, it means you are in DEBUG mode.");
    const TUN_NAME: &str = "tun0";

    let addr = "0.0.0.0:9999";
    println!("Insecure server is running at tcp: {}", addr);
    let tcp_listener = TcpListener::bind(addr).await.unwrap();

    let source_addr = Ipv4Addr::new(10, 0, 0, 2);
    let nat_config = NatConfig::default(source_addr);

    let nat = Nat::with_config(nat_config);
    let tun_stream = TunStream::new(TUN_NAME).unwrap();

    loop {
        let (client, addr) = tcp_listener.accept().await.unwrap();
        println!("Client connected: {}", addr);

        handle_client(client, nat.clone(), tun_stream.clone()).await;
        println!("Client disconnected {}.", addr);
    }
}
