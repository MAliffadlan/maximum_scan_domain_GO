package geoip

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// Result holds geolocation data
type Result struct {
	IP          string `json:"ip"`
	Country     string `json:"country"`
	CountryCode string `json:"country_code"`
	Region      string `json:"region"`
	City        string `json:"city"`
	Zip         string `json:"zip"`
	Lat         float64 `json:"lat"`
	Lon         float64 `json:"lon"`
	Timezone    string `json:"timezone"`
	ISP         string `json:"isp"`
	Org         string `json:"org"`
	AS          string `json:"as"`
	Error       string `json:"error,omitempty"`
}

type ipAPIResponse struct {
	Status      string  `json:"status"`
	Country     string  `json:"country"`
	CountryCode string  `json:"countryCode"`
	Region      string  `json:"region"`
	RegionName  string  `json:"regionName"`
	City        string  `json:"city"`
	Zip         string  `json:"zip"`
	Lat         float64 `json:"lat"`
	Lon         float64 `json:"lon"`
	Timezone    string  `json:"timezone"`
	ISP         string  `json:"isp"`
	Org         string  `json:"org"`
	AS          string  `json:"as"`
	Query       string  `json:"query"`
}

// Run performs GeoIP lookup via ip-api.com
func Run(ctx context.Context, ip string) (*Result, error) {
	result := &Result{}

	if ip == "" {
		result.Error = "no IP provided"
		return result, nil
	}

	client := &http.Client{Timeout: 10 * time.Second}
	url := fmt.Sprintf("http://ip-api.com/json/%s?fields=status,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,query", ip)

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		result.Error = err.Error()
		return result, nil
	}
	req.Header.Set("User-Agent", "DomainProbe/2.0")

	resp, err := client.Do(req)
	if err != nil {
		result.Error = fmt.Sprintf("HTTP error: %v", err)
		return result, nil
	}
	defer resp.Body.Close()

	var geo ipAPIResponse
	if err := json.NewDecoder(resp.Body).Decode(&geo); err != nil {
		result.Error = fmt.Sprintf("JSON error: %v", err)
		return result, nil
	}

	if geo.Status != "success" {
		result.Error = "API returned non-success status"
		return result, nil
	}

	result.IP = geo.Query
	result.Country = geo.Country
	result.CountryCode = geo.CountryCode
	result.Region = geo.RegionName
	result.City = geo.City
	result.Zip = geo.Zip
	result.Lat = geo.Lat
	result.Lon = geo.Lon
	result.Timezone = geo.Timezone
	result.ISP = geo.ISP
	result.Org = geo.Org
	result.AS = geo.AS

	return result, nil
}
