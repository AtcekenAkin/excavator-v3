package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	tls_client "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

func main() {
	banner := `
    ███████╗██╗  ██╗ ██████╗ █████╗ ██╗   ██╗ █████╗ ████████╗ ██████╗ ██████╗ 
    ██╔════╝╚██╗██╔╝██╔════╝██╔══██╗██║   ██║██╔══██╗╚══██╔══╝██╔═══██╗██╔══██╗
    █████╗   ╚███╔╝ ██║     ███████║██║   ██║███████║   ██║   ██║   ██║██████╔╝
    ██╔══╝   ██╔██╗ ██║     ██╔══██║╚██╗ ██╔╝██╔══██║   ██║   ██║   ██║██╔══██╗
    ███████╗██╔╝ ██╗╚██████╗██║  ██║ ╚████╔╝ ██║  ██║   ██║   ╚██████╔╝██║  ██║
    ╚══════╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝  ╚═══╝  ╚═╝  ╚═╝   ╚═╝    ╚═════╝ ╚═╝  ╚═╝
              [ v3.0 EXCAVATOR TOR EDITION ] - Multi-Threaded Intel Crawler
    `
	fmt.Println(banner)

	if len(os.Args) < 3 {
		fmt.Println("---------------------------------------------------------")
		fmt.Println("[!] EKSİK ARGÜMAN TESPİT EDİLDİ")
		fmt.Println("---------------------------------------------------------")
		fmt.Println("KULLANIM:")
		fmt.Println("  ./scraper.exe <hedef_dosya> <thread_sayisi>")
		fmt.Println("")
		fmt.Println("PARAMETRELER:")
		fmt.Println("  <hedef_dosya>   : Linklerin bulunduğu .yaml veya .txt dosyası.")
		fmt.Println("  <thread_sayisi> : Aynı anda taranacak site sayısı (Örn: 1-10).")
		fmt.Println("")
		fmt.Println("ÖRNEK:")
		fmt.Println("  scraper.exe targets.yaml 5")
		fmt.Println("---------------------------------------------------------")
		return
	}

	targetsFile := os.Args[1]
	workerCount, err := strconv.Atoi(os.Args[2])
	if err != nil || workerCount < 1 {
		fmt.Println("[!] Hata: Geçerli bir thread sayısı giriniz.")
		return
	}

	proxyAddr := "socks5://127.0.0.1:9150"

	os.MkdirAll("results", os.ModePerm)
	reportFile, _ := os.OpenFile("scan_report.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND|os.O_SYNC, 0666)
	defer reportFile.Close()

	fmt.Printf("[CHECK] Tor bağlantısı doğrulanıyor (%s)...\n", proxyAddr)
	if !checkTor(proxyAddr) {
		fmt.Println("[!] HATA: Tor ağına bağlı değilsiniz!")
		return
	}
	fmt.Printf("[OK] Tor Aktif. %d thread ile tarama başlıyor... \n", workerCount)

	jobs := make(chan string)
	var wg sync.WaitGroup

	options := []tls_client.HttpClientOption{
		tls_client.WithClientProfile(profiles.Chrome_120),
		tls_client.WithProxyUrl(proxyAddr),
		tls_client.WithInsecureSkipVerify(),
	}
	client, _ := tls_client.NewHttpClient(tls_client.NewNoopLogger(), options...)

	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ProxyServer(proxyAddr),
		chromedp.Flag("headless", true),
		chromedp.Flag("disable-blink-features", "AutomationControlled"),
	)
	allocCtx, cancel := chromedp.NewExecAllocator(context.Background(), opts...)
	defer cancel()

	for i := 1; i <= workerCount; i++ {
		wg.Add(1)
		go worker(i, jobs, &wg, client, allocCtx, reportFile)
	}

	file, err := os.Open(targetsFile)
	if err != nil {
		log.Fatalf("[!] Dosya okunamadı: %v", err)
	}
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		url := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "-"))
		if url != "" && !strings.HasPrefix(url, "#") {
			jobs <- normalizeURL(url)
		}
	}
	file.Close()
	close(jobs)
	wg.Wait()

	fmt.Println("\n--- Görev Tamamlandı. Sonuclar 'results' klasöründe. ---")
}

func worker(id int, jobs <-chan string, wg *sync.WaitGroup, client tls_client.HttpClient, allocCtx context.Context, report *os.File) {
	defer wg.Done()
	for url := range jobs {
		fmt.Printf("[Worker %d] Hedef: %s\n", id, url)
		dirName := "results/" + createFileName(url)
		os.MkdirAll(dirName, 0755)

		req, reqErr := fhttp.NewRequest("GET", url, nil)
		if reqErr != nil {
			report.WriteString(fmt.Sprintf("[%s] W%d | REQ_ERR | %s (%v)\n", time.Now().Format("15:04:05"), id, url, reqErr))
			continue
		}
		req.Header.Set("user-agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")

		resp, err := client.Do(req)

		// panic hatası için
		if err == nil && resp != nil && resp.Body != nil {
			// Yanıt gövdesini oku
			body, readErr := io.ReadAll(resp.Body)
			resp.Body.Close() // Okuma biter bitmez kapat

			if readErr == nil {
				htmlContent := string(body)
				os.WriteFile(dirName+"/content.html", body, 0644)
				extractAndSaveLinks(htmlContent, dirName)
				report.WriteString(fmt.Sprintf("[%s] W%d | SUCCESS | HTML & Links | %s\n", time.Now().Format("15:04:05"), id, url))
			} else {
				report.WriteString(fmt.Sprintf("[%s] W%d | READ_ERR | %s (%v)\n", time.Now().Format("15:04:05"), id, url, readErr))
			}
		} else {
			// Hata durumunu logla
			failMsg := "Nil Response"
			if err != nil {
				failMsg = err.Error()
			}
			report.WriteString(fmt.Sprintf("[%s] W%d | FAILED  | HTML | %s (%s)\n", time.Now().Format("15:04:05"), id, url, failMsg))
		}

		// 4. Screenshot Al
		shotPath := dirName + "/screenshot.png"
		ssErr := takeFullScreenshot(allocCtx, url, shotPath)
		if ssErr == nil {
			report.WriteString(fmt.Sprintf("[%s] W%d | SUCCESS | Screenshot | %s\n", time.Now().Format("15:04:05"), id, url))
		} else {
			report.WriteString(fmt.Sprintf("[%s] W%d | FAILED  | Screenshot | %s (%v)\n", time.Now().Format("15:04:05"), id, url, ssErr))
		}
		report.Sync()
	}
}

func extractAndSaveLinks(html, dir string) {
	re := regexp.MustCompile(`href=["'](http[s]?://[a-zA-Z0-9\-\.]+\.onion[^"']*)["']`)
	matches := re.FindAllStringSubmatch(html, -1)

	var links []string
	for _, match := range matches {
		links = append(links, match[1])
	}

	if len(links) > 0 {
		os.WriteFile(dir+"/extracted_links.txt", []byte(strings.Join(links, "\n")), 0644)
	}
}

func checkTor(proxyAddr string) bool {
	options := []tls_client.HttpClientOption{tls_client.WithProxyUrl(proxyAddr)}
	client, _ := tls_client.NewHttpClient(tls_client.NewNoopLogger(), options...)
	req, _ := fhttp.NewRequest("GET", "https://check.torproject.org", nil)

	resp, err := client.Do(req)
	if err != nil || resp == nil || resp.Body == nil {
		return false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return strings.Contains(string(body), "Congratulations")
}

func normalizeURL(url string) string {
	url = strings.ReplaceAll(url, "[.]", ".")
	url = strings.ReplaceAll(url, "hxxp", "http")
	if !strings.HasPrefix(url, "http") {
		return "http://" + url
	}
	return url
}

func createFileName(url string) string {
	r := strings.NewReplacer("http://", "", "https://", "", "/", "_", ".", "_", ":", "")
	return r.Replace(url)
}

func takeFullScreenshot(allocCtx context.Context, url string, fileName string) error {
	ctx, cancel := chromedp.NewContext(allocCtx)
	defer cancel()
	ctx, cancel = context.WithTimeout(ctx, 90*time.Second)
	defer cancel()

	var buf []byte
	return chromedp.Run(ctx,
		chromedp.Navigate(url),
		chromedp.Sleep(7*time.Second),
		chromedp.ActionFunc(func(ctx context.Context) error {
			_, _, contentSize, _, _, _, err := page.GetLayoutMetrics().Do(ctx)
			if err != nil {
				return err
			}
			emulation.SetDeviceMetricsOverride(int64(contentSize.Width), int64(contentSize.Height), 1, false).Do(ctx)
			buf, err = page.CaptureScreenshot().WithQuality(90).Do(ctx)
			if err != nil {
				return err
			}
			return os.WriteFile(fileName, buf, 0644)
		}),
	)
}
