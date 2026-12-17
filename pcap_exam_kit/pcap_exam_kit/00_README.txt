==================================================================
 pcap 시험 준비 패키지
==================================================================

■ 들어 있는 것
  pcap_analyzer.py                 분석 프로그램 (1~9번 정답 + GNS3 설정까지 출력)
  scapy-2.8.0-py3-none-any.whl     인터넷이 안 될 때 쓰는 scapy 설치 파일
  samples\1.pcap ~ 10.pcap         연습용 pcap 10개 (수업 파일)
  merged\exam_merged.pcap          위 10개를 하나로 합친 연습 파일 (시험처럼 파일 1개)
  expected_answers.txt             연습 파일로 돌렸을 때 나와야 하는 정답
  gns3_class_topology.txt          수업 그림(100.100.100.0/24 ~ 200.200.200.0/24) GNS3 설정
  00_README.txt                    지금 이 파일


==================================================================
 1. 학교 PC 세팅 체크리스트 (위에서부터 순서대로)
==================================================================
 [ ] 압축 풀기
     바탕화면 등에 폴더째 풀고, VS Code 에서 File > Open Folder 로 그 폴더 열기

 [ ] 터미널 열기
     VS Code 에서 Ctrl + ` (또는 Terminal > New Terminal)

 [ ] 파이썬 확인
        python --version
     -> Python 3.8 이상이면 OK
     -> 없으면 python.org 에서 설치. 설치 첫 화면에서 "Add python.exe to PATH" 꼭 체크

 [ ] scapy 설치 (인터넷이 될 때)
        python -m pip install scapy matplotlib
     인터넷이 안 될 때 (압축 푼 폴더에서)
        python -m pip install scapy-2.8.0-py3-none-any.whl
     ※ matplotlib 은 구성도 그림(PNG)용이라 없어도 나머지는 다 나옴

 [ ] 설치 확인
        python -c "import scapy; print(scapy.__version__)"
     -> 2.8.0 처럼 버전이 나오면 OK

 [ ] 연습 실행 1 - 파일 1개 (시험과 같은 방식)
        python pcap_analyzer.py merged\exam_merged.pcap
     -> 맨 아래 "정답 요약" 이 expected_answers.txt 와 같으면 성공

 [ ] 연습 실행 2 - 폴더 (파일 10개)
        python pcap_analyzer.py samples

 [ ] 결과 파일 확인 - pcap 이 있는 폴더에 아래 파일이 생겼는지
        analysis_result.txt   화면 출력 전체
        gns3_config.txt       라우터 설정
        network_topology.png  구성도 그림 (matplotlib 을 설치했을 때만)

 [ ] GNS3 확인 (마지막 과제용)
     c7200 라우터 템플릿이 있는지, slot 1 에 시리얼 모듈(PA-4T+)을 넣을 수 있는지
     클라이언트(칼리)와 서버(우분투) 가상머신이 GNS3 에 붙는지

 안 될 때
   - 'python' 을 찾을 수 없음   ->  python 대신 py 로 실행 (예: py pcap_analyzer.py ...)
   - No module named 'scapy'    ->  Ctrl+Shift+P > "Python: Select Interpreter" 에서
                                    scapy 를 설치한 파이썬을 고르고 터미널 새로 열기
   - 한글이 깨짐                ->  python -X utf8 pcap_analyzer.py 파일.pcap
   - 파일을 못 찾음             ->  파일 이름에 공백이 있으면 "따옴표"로 감싸기


==================================================================
 2. 시험 때
==================================================================
     python pcap_analyzer.py 시험파일.pcap

 출력 순서
   [0] pcap 에 들어 있는 프로토콜 / 포트 한눈에 보기
   [1] ping   [2] nslookup   [3] ftp   [4] hydra   [5] nmap
   [6] traceroute   [7] http   [8] ssh   [9] 네트워크 구성   [9-1] GNS3 설정
   [참고] 포트 암기표
   정답 요약   <- 1~9번 답을 한 줄씩 정리 (여기부터 보면 됨)

 - No. = Wireshark 의 No.(패킷 번호). 파일이 1개라 '파일명' 대신 No. 범위를 적으면 됨
 - 항목마다 Wireshark 필터가 같이 나옴 -> 그대로 붙여 넣어서 확인 가능


==================================================================
 3. 패킷 파일이 다르면?
==================================================================
 파일 이름이 아니라 '패킷 내용'으로 찾기 때문에, 같은 종류의 통신이 들어 있으면
 다른 파일이어도 답이 나옵니다.
   확인한 것: 10개를 시간순으로 합친 파일 / 순서대로 이어 붙인 파일 / pcapng /
             포트 7개만 스캔한 경우 / ping 응답이 없는 경우 / 라우터 2대, 4대 구성

 하지만 만든 방식이 다르면 '찾지 못함' 이나 틀린 값이 나올 수 있습니다.
   - traceroute 를 ICMP 방식으로 한 경우 (traceroute -I, 윈도우 tracert)  -> [6] 못 찾음
   - hydra 패킷이 SSH 가 아닌 다른 서비스(예: FTP) 로그인 시도인 경우      -> [4] 못 찾음
     (FTP 라면 [3] 에 로그인 시도가 여러 개 보임)
   - nslookup 직후 바로 다른 명령을 실행한 경우                           -> [2] 를 놓칠 수 있음

 그리고 아래는 원래부터 '추정' 이 섞인 값입니다.
   - hydra 성공/실패 (SSH 는 암호화라 서버 응답 시간과 크기로 판단)
   - traceroute 첫 홉 주소 (역방향 DNS 조회로 확인)
   - 구성도의 서버쪽 게이트웨이(.254), 서브넷 마스크(/24, /30), router-id

 -> '찾지 못함' 이 나오거나 값이 이상하면, 출력에 있는 Wireshark 필터로 직접 확인하세요.


==================================================================
 4. 명령어 모음
==================================================================
 (1) GNS3 라우터 (Cisco)
     설정 붙여 넣기: gns3_config.txt (시험 pcap 기준) 또는 gns3_class_topology.txt (수업 그림)
                    [A] 인터페이스+DHCP 먼저  ->  [B] 정적 또는 [C] OSPF 중 하나
     show ip interface brief     인터페이스가 up / up 인지
     show ip route               정적이면 S, OSPF 면 O 로 경로가 보이는지
     show ip ospf neighbor       OSPF 이웃이 FULL 인지
     show ip dhcp binding        (R1) PC 에게 나눠 준 IP
     show cdp neighbors          옆에 연결된 라우터 이름 / 인터페이스
     show running-config         지금 설정 전체
     write memory                저장 (안 하면 껐다 켤 때 사라짐)

 (2) 클라이언트 (칼리)
     ip a                        IP 를 받았는지 (DHCP)
     ping -c 4 서버IP
     traceroute 서버IP           홉 순서가 구성도와 같은지
     IP 를 못 받으면: 네트워크 연결을 껐다 켜거나  sudo dhclient eth0

 (3) 서버 (우분투)
     ip a                                            IP / 인터페이스 이름 확인
     sudo systemctl status vsftpd                    FTP 서버 동작 확인 (apache2, ssh 도 같은 방식)
     sudo tail -f /var/log/vsftpd.log                FTP 로그 실시간 보기 (Ctrl+C 로 종료)
     sudo cat /var/log/vsftpd.log > ~/vsftpd_log.txt  로그 저장
     sudo tcpdump -i enp0s8 icmp                     ping 패킷 보기 (enp0s8 자리는 ip a 로 확인한 이름)
     sudo sysctl -w net.ipv4.icmp_echo_ignore_all=1  ping 막기   (=0 이면 다시 허용)

 (4) Wireshark 확인용 필터
     ping         icmp.type == 8 || icmp.type == 0
     nslookup     dns
     ftp          ftp || ftp-data
     hydra        ssh.protocol contains "libssh"
     nmap         tcp.flags.syn == 1 && tcp.flags.ack == 0
     traceroute   icmp.type == 11 || icmp.type == 3
     http         http
     ssh          ssh
     라우터 정보  cdp


==================================================================
 5. 포트 암기표 (nmap 결과의 SERVICE 이름)
==================================================================
     21   ftp       파일 전송
     22   ssh       원격 접속 (암호화)
     23   telnet    원격 접속 (암호화 안 됨)
     53   domain    DNS        <- nmap 은 dns 가 아니라 domain 으로 표시
     80   http      웹
     110  pop3      메일 받기
     143  imap      메일 받기
     그 밖에: 20 ftp-data, 25 smtp, 443 https, 993 imaps, 995 pop3s, 3306 mysql, 3389 ms-wbt-server
