package main

import (
"bufio"
"bytes"
"crypto/tls"
"encoding/binary"
"flag"
"fmt"
"io"
"log"
"net"
"net/http"
"regexp"
"strings"
"sync"
"sync/atomic"
"time"
)

var (
activeConnections int32 // 用于跟踪活跃连接的数量

// 连接池相关
connPoolSize = 100 // 每个目标地址的连接池大小
connPools    sync.Map // map[string]*connectionPool

// Buffer 池 - 使用 64KB 缓冲区减少系统调用次数
bufferSize = 64 * 1024
bufferPool = sync.Pool{
New: func() interface{} {
return make([]byte, bufferSize)
},
}
)

// connectionPool 简单的连接池实现
type connectionPool struct {
targetAddr string
conns      chan net.Conn
mu         sync.Mutex
closed     bool
}

// newConnectionPool 创建连接池
func newConnectionPool(targetAddr string, size int) *connectionPool {
pool := &connectionPool{
targetAddr: targetAddr,
conns:      make(chan net.Conn, size),
}

// 预创建一些连接（可选，根据需要调整）
go pool.warmup(10)

return pool
}

// warmup 预热连接池
func (p *connectionPool) warmup(count int) {
for i := 0; i < count; i++ {
conn, err := net.DialTimeout("tcp", p.targetAddr, 5*time.Second)
if err != nil {
continue
}
select {
case p.conns <- conn:
default:
conn.Close()
}
}
}

// get 从池中获取连接
func (p *connectionPool) get() (net.Conn, error) {
p.mu.Lock()
if p.closed {
p.mu.Unlock()
return nil, fmt.Errorf("连接池已关闭")
}
p.mu.Unlock()

// 尝试从池中获取
select {
case conn := <-p.conns:
// 检查连接是否仍然有效
if conn == nil {
return p.dialNew()
}
// 设置读超时来检测连接状态
conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
buf := make([]byte, 1)
n, err := conn.Read(buf)
if err == io.EOF || (err == nil && n > 0) {
// 连接已关闭或有数据，不能使用
conn.Close()
return p.dialNew()
}
if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
// 超时是正常的，连接可用
conn.SetReadDeadline(time.Time{})
return conn, nil
}
// 其他错误，关闭并创建新连接
conn.Close()
return p.dialNew()
default:
// 池为空，直接创建新连接
return p.dialNew()
}
}

// dialNew 创建新连接
func (p *connectionPool) dialNew() (net.Conn, error) {
return net.DialTimeout("tcp", p.targetAddr, 5*time.Second)
}

// put 归还连接到池
func (p *connectionPool) put(conn net.Conn) {
if conn == nil {
return
}

p.mu.Lock()
if p.closed {
p.mu.Unlock()
conn.Close()
return
}
p.mu.Unlock()

// 清理连接状态
conn.SetReadDeadline(time.Time{})
conn.SetWriteDeadline(time.Time{})

select {
case p.conns <- conn:
default:
// 池已满，关闭连接
conn.Close()
}
}

// close 关闭连接池
func (p *connectionPool) close() {
p.mu.Lock()
defer p.mu.Unlock()

if p.closed {
return
}
p.closed = true

close(p.conns)
for conn := range p.conns {
if conn != nil {
conn.Close()
}
}
}

// getOrCreatePool 获取或创建连接池
func getOrCreatePool(targetAddr string) *connectionPool {
if pool, ok := connPools.Load(targetAddr); ok {
return pool.(*connectionPool)
}

pool := newConnectionPool(targetAddr, connPoolSize)
actual, _ := connPools.LoadOrStore(targetAddr, pool)
return actual.(*connectionPool)
}

func main() {
// 解析命令行参数
localAddr := flag.String("src", "0.0.0.0:1234", "本地监听的 IP 和端口")
forwardAddrs := flag.String("dst", "127.0.0.1:4321", "转发的目标 IP 和端口，多目标模式用逗号分隔 (第一个是非 TLS 地址，第二个是 TLS 地址，多出部分地址无效)")
cidrs := flag.String("cidr", "0.0.0.0/0,::/0", "允许的来源 IP 范围 (CIDR),多个范围用逗号分隔")
domainList := flag.String("domain", "*", "允许的域名列表，用逗号分隔，支持通配符*,默认转发所有域名")
flag.Parse()

// 解析多个 CIDR 范围
allowedNets := []*net.IPNet{}
for _, cidr := range strings.Split(*cidrs, ",") {
_, allowedNet, err := net.ParseCIDR(cidr)
if err != nil {
log.Fatalf("无法解析 CIDR: %v", err)
}
allowedNets = append(allowedNets, allowedNet)
}

// 解析允许的域名列表
allowedDomains := strings.Split(*domainList, ",")

// 解析多个目标地址
destAddrs := strings.Split(*forwardAddrs, ",")

// 监听本地地址
listener, err := net.Listen("tcp", *localAddr)
if err != nil {
log.Fatalf("无法监听 %s: %v", *localAddr, err)
}
defer listener.Close()
log.Printf("正在监听 %s 并转发到 %v", *localAddr, destAddrs)

for {
// 接受客户端连接
conn, err := listener.Accept()
if err != nil {
log.Printf("接受连接时发生错误：%v", err)
continue
}

// 检查来源 IP 是否在白名单内
clientIP, _, err := net.SplitHostPort(conn.RemoteAddr().String())
if err != nil {
log.Printf("无法解析客户端地址：%v", err)
conn.Close()
continue
}

clientIPAddr := net.ParseIP(clientIP)
allowed := false
for _, allowedNet := range allowedNets {
if allowedNet.Contains(clientIPAddr) {
allowed = true
break
}
}

if !allowed {
log.Printf("拒绝访问：IP %s 不在允许的范围内 (%s)", clientIP, *cidrs)
conn.Close()
continue
}

// 增加活跃连接数
atomic.AddInt32(&activeConnections, 1)
log.Printf("允许访问：IP %s 在允许的范围内 (%s)", clientIP, *cidrs)
log.Printf("新连接建立，当前活跃连接数：%d", atomic.LoadInt32(&activeConnections))

// 处理连接
go handleConnection(conn, destAddrs, allowedDomains)
}
}

func handleConnection(conn net.Conn, destAddrs []string, allowedDomains []string) {
defer func() {
// 减少活跃连接数
atomic.AddInt32(&activeConnections, -1)
log.Printf("连接关闭，当前活跃连接数：%d", atomic.LoadInt32(&activeConnections))
conn.Close()
}()

// 使用 Buffer 池获取缓冲区
buf := bufferPool.Get().([]byte)
defer bufferPool.Put(buf)

n, err := conn.Read(buf)
if err != nil {
log.Printf("读取连接数据时发生错误：%v", err)
return
}

var forwardAddr string
if n > 0 && buf[0] == 0x16 { // 判断是否是 TLS 握手开始的第一个字节
// TLS 数据处理
if len(destAddrs) >= 2 {
forwardAddr = destAddrs[1] // 使用第二个地址
} else if len(destAddrs) == 1 {
forwardAddr = destAddrs[0] // 只有一个地址也可以使用
} else {
return
}
log.Printf("转发 TLS 数据到：%s", forwardAddr) // 显示转发地址
handleHTTPS(conn, forwardAddr, allowedDomains, buf[:n])
} else {
// HTTP 数据处理
if len(destAddrs) > 0 {
forwardAddr = destAddrs[0]                 // 使用第一个地址
log.Printf("转发 非 TLS 数据到：%s", forwardAddr) // 显示转发地址
handleHTTP(conn, forwardAddr, allowedDomains, buf[:n])
} else {
return
}
}
}

func handleHTTP(conn net.Conn, forwardAddr string, allowedDomains []string, initialData []byte) {
reader := bufio.NewReader(io.MultiReader(bytes.NewReader(initialData), conn))
req, err := http.ReadRequest(reader)
if err != nil {
log.Printf("读取 HTTP 请求时发生错误：%v", err)
return
}

host := req.Host
if strings.Contains(host, ":") {
host, _, _ = net.SplitHostPort(host)
}

if !isAllowedDomain(host, allowedDomains) {
log.Printf("拒绝访问：Host %s 不在允许的域名列表中", host)
return
}
log.Printf("允许访问：Host %s 在允许的域名列表中", host)

// 从连接池获取连接
pool := getOrCreatePool(forwardAddr)
forwardConn, err := pool.get()
if err != nil {
log.Printf("无法连接到 %s: %v", forwardAddr, err)
return
}

// 标记连接是否需要归还（如果出错则不归还）
connReturned := false
defer func() {
if !connReturned && forwardConn != nil {
forwardConn.Close()
}
}()

// 将初始数据发送给目标服务器
_, err = forwardConn.Write(initialData)
if err != nil {
log.Printf("向目标服务器发送初始数据时出错：%v", err)
forwardConn.Close()
return
}

// 开始双向数据转发
handleTCPForward(conn, forwardConn)
connReturned = true
pool.put(forwardConn)
}

func handleHTTPS(conn net.Conn, forwardAddr string, allowedDomains []string, initialData []byte) {
// 读取 TLS ClientHello 消息
clientHello, err := readClientHello(initialData)
if err != nil {
log.Printf("读取 ClientHello 时发生错误：%v", err)
return
}

// 验证 SNI
sni := clientHello.ServerName
if !isAllowedDomain(sni, allowedDomains) {
log.Printf("拒绝访问：SNI %s 不在允许的域名列表中", sni)
return
}
log.Printf("允许访问：SNI %s 在允许的域名列表中", sni)

// 从连接池获取连接
pool := getOrCreatePool(forwardAddr)
forwardConn, err := pool.get()
if err != nil {
log.Printf("无法连接到 %s: %v", forwardAddr, err)
return
}

// 标记连接是否需要归还（如果出错则不归还）
connReturned := false
defer func() {
if !connReturned && forwardConn != nil {
forwardConn.Close()
}
}()

// 将初始数据发送给目标服务器
_, err = forwardConn.Write(initialData)
if err != nil {
log.Printf("向目标服务器发送初始数据时出错：%v", err)
forwardConn.Close()
return
}

// 开始双向数据转发
handleTCPForward(conn, forwardConn)
connReturned = true
pool.put(forwardConn)
}

func handleTCPForward(clientConn, serverConn net.Conn) {
var wg sync.WaitGroup
wg.Add(2)

// 使用优化的 buffer 进行数据传输
buf := bufferPool.Get().([]byte)
defer bufferPool.Put(buf)

go func() {
defer wg.Done()
io.CopyBuffer(serverConn, clientConn, buf)
serverConn.(*net.TCPConn).CloseWrite()
}()

go func() {
defer wg.Done()
io.CopyBuffer(clientConn, serverConn, buf)
clientConn.(*net.TCPConn).CloseWrite()
}()

wg.Wait()
}

func isAllowedDomain(host string, allowedDomains []string) bool {
if len(allowedDomains) == 1 && allowedDomains[0] == "*" {
return true
}

for _, pattern := range allowedDomains {
if matchDomain(host, pattern) {
return true
}
}

return false
}

func matchDomain(host, pattern string) bool {
regexPattern := strings.Replace(pattern, ".", "\\.", -1)
regexPattern = strings.Replace(regexPattern, "*", ".*", -1)
regexPattern = "^" + regexPattern + "$"

matched, err := regexp.MatchString(regexPattern, host)
if err != nil {
log.Printf("域名匹配出错：%v", err)
return false
}
return matched
}

func readClientHello(data []byte) (*tls.ClientHelloInfo, error) {
reader := bytes.NewReader(data)
hello := &tls.ClientHelloInfo{}

// 跳过 TLS 记录层头部
reader.Seek(5, io.SeekStart)

// 读取 Handshake 消息类型
var handshakeType uint8
if err := binary.Read(reader, binary.BigEndian, &handshakeType); err != nil {
return nil, err
}

// 确保是 ClientHello 消息
if handshakeType != 1 {
return nil, fmt.Errorf("不是 ClientHello 消息")
}

// 跳过 Handshake 消息长度
reader.Seek(3, io.SeekCurrent)

// 跳过协议版本和随机数
reader.Seek(34, io.SeekCurrent)

// 跳过 Session ID
var sessionIDLength uint8
binary.Read(reader, binary.BigEndian, &sessionIDLength)
reader.Seek(int64(sessionIDLength), io.SeekCurrent)

// 跳过密码套件
var cipherSuitesLength uint16
binary.Read(reader, binary.BigEndian, &cipherSuitesLength)
reader.Seek(int64(cipherSuitesLength), io.SeekCurrent)

// 跳过压缩方法
var compressionMethodsLength uint8
binary.Read(reader, binary.BigEndian, &compressionMethodsLength)
reader.Seek(int64(compressionMethodsLength), io.SeekCurrent)

// 读取扩展部分
var extensionsLength uint16
if err := binary.Read(reader, binary.BigEndian, &extensionsLength); err != nil {
return nil, err
}

extensionsData := make([]byte, extensionsLength)
if _, err := io.ReadFull(reader, extensionsData); err != nil {
return nil, err
}

// 解析扩展以查找 SNI
for len(extensionsData) > 4 {
extensionType := binary.BigEndian.Uint16(extensionsData[:2])
extensionLength := binary.BigEndian.Uint16(extensionsData[2:4])
extensionData := extensionsData[4 : 4+extensionLength]

if extensionType == 0 { // Server Name Indication
if len(extensionData) > 2 {
listLength := binary.BigEndian.Uint16(extensionData[:2])
nameList := extensionData[2 : 2+listLength]
if len(nameList) > 3 {
nameType := nameList[0]
if nameType == 0 { // host_name
nameLength := binary.BigEndian.Uint16(nameList[1:3])
if len(nameList) >= int(3+nameLength) {
hello.ServerName = string(nameList[3 : 3+nameLength])
return hello, nil
}
}
}
}
}

extensionsData = extensionsData[4+extensionLength:]
}

return hello, nil
}
