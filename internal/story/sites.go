package story

import "strings"

// Site is a data centre's town, named after its airport.
type Site struct {
	Code         string // "fra"
	City, Region string
	Country, CC  string
	Lat, Lon     float64
	Zone         string // "Europe/Berlin"
	AWS          string // the nearest AWS region
}

// Sites are those that a code or a country's two letters name.
func Sites(name string) (l []Site) {
	for _, s := range sites {
		if name != "" && (strings.EqualFold(name, s.Code) || strings.EqualFold(name, s.CC)) {
			l = append(l, s)
		}
	}
	return l
}

func codes(l []Site) (c []string) {
	for _, s := range l {
		c = append(c, s.Code)
	}
	return c
}

var sites = []Site{
	{"syd", "Sydney", "New South Wales", "Australia", "AU", -33.8678, 151.2073, "Australia/Sydney", "ap-southeast-2"},
	{"mel", "Melbourne", "Victoria", "Australia", "AU", -37.8140, 144.9633, "Australia/Melbourne", "ap-southeast-4"},
	{"akl", "Auckland", "Auckland", "New Zealand", "NZ", -36.8485, 174.7635, "Pacific/Auckland", "ap-southeast-2"},
	{"sin", "Singapore", "Singapore", "Singapore", "SG", 1.2897, 103.8501, "Asia/Singapore", "ap-southeast-1"},
	{"kul", "Kuala Lumpur", "Kuala Lumpur", "Malaysia", "MY", 3.1412, 101.6865, "Asia/Kuala_Lumpur", "ap-southeast-5"},
	{"cgk", "Jakarta", "Jakarta", "Indonesia", "ID", -6.2146, 106.8451, "Asia/Jakarta", "ap-southeast-3"},
	{"bkk", "Bangkok", "Bangkok", "Thailand", "TH", 13.7540, 100.5014, "Asia/Bangkok", "ap-southeast-7"},
	{"hnd", "Tokyo", "Tokyo", "Japan", "JP", 35.6895, 139.6917, "Asia/Tokyo", "ap-northeast-1"},
	{"kix", "Osaka", "Osaka", "Japan", "JP", 34.6938, 135.5011, "Asia/Tokyo", "ap-northeast-3"},
	{"icn", "Seoul", "Seoul", "South Korea", "KR", 37.5660, 126.9784, "Asia/Seoul", "ap-northeast-2"},
	{"tpe", "Taipei", "Taiwan", "Taiwan", "TW", 25.0478, 121.5319, "Asia/Taipei", "ap-east-2"},
	{"hkg", "Hong Kong", "Hong Kong", "Hong Kong", "HK", 22.2783, 114.1747, "Asia/Hong_Kong", "ap-east-1"},
	{"bom", "Mumbai", "Maharashtra", "India", "IN", 19.0728, 72.8826, "Asia/Kolkata", "ap-south-1"},
	{"hyd", "Hyderabad", "Telangana", "India", "IN", 17.3840, 78.4564, "Asia/Kolkata", "ap-south-2"},
	{"dxb", "Dubai", "Dubai", "United Arab Emirates", "AE", 25.0772, 55.3093, "Asia/Dubai", "me-central-1"},
	{"tlv", "Tel Aviv", "Tel Aviv", "Israel", "IL", 32.0809, 34.7806, "Asia/Jerusalem", "il-central-1"},
	{"jnb", "Johannesburg", "Gauteng", "South Africa", "ZA", -26.2023, 28.0436, "Africa/Johannesburg", "af-south-1"},
	{"cpt", "Cape Town", "Western Cape", "South Africa", "ZA", -33.9258, 18.4232, "Africa/Johannesburg", "af-south-1"},
	{"lhr", "London", "England", "United Kingdom", "GB", 51.5085, -0.1257, "Europe/London", "eu-west-2"},
	{"man", "Manchester", "England", "United Kingdom", "GB", 53.4809, -2.2374, "Europe/London", "eu-west-2"},
	{"dub", "Dublin", "Leinster", "Ireland", "IE", 53.3331, -6.2489, "Europe/Dublin", "eu-west-1"},
	{"cdg", "Paris", "Île-de-France", "France", "FR", 48.8534, 2.3488, "Europe/Paris", "eu-west-3"},
	{"mrs", "Marseille", "Provence-Alpes-Côte d'Azur", "France", "FR", 43.2970, 5.3811, "Europe/Paris", "eu-west-3"},
	{"ams", "Amsterdam", "North Holland", "The Netherlands", "NL", 52.3740, 4.8897, "Europe/Amsterdam", "eu-central-1"},
	{"bru", "Brussels", "Brussels Capital", "Belgium", "BE", 50.8505, 4.3488, "Europe/Brussels", "eu-central-1"},
	{"fra", "Frankfurt am Main", "Hesse", "Germany", "DE", 50.1155, 8.6842, "Europe/Berlin", "eu-central-1"},
	{"muc", "Munich", "Bavaria", "Germany", "DE", 48.1374, 11.5755, "Europe/Berlin", "eu-central-1"},
	{"ber", "Berlin", "Berlin", "Germany", "DE", 52.5244, 13.4105, "Europe/Berlin", "eu-central-1"},
	{"zrh", "Zürich", "Zurich", "Switzerland", "CH", 47.3667, 8.5500, "Europe/Zurich", "eu-central-2"},
	{"vie", "Vienna", "Vienna", "Austria", "AT", 48.2085, 16.3721, "Europe/Vienna", "eu-central-1"},
	{"mil", "Milan", "Lombardy", "Italy", "IT", 45.4643, 9.1895, "Europe/Rome", "eu-south-1"},
	{"mad", "Madrid", "Madrid", "Spain", "ES", 40.4165, -3.7026, "Europe/Madrid", "eu-south-2"},
	{"lis", "Lisbon", "Lisbon", "Portugal", "PT", 38.7167, -9.1333, "Europe/Lisbon", "eu-south-2"},
	{"cph", "Copenhagen", "Capital Region", "Denmark", "DK", 55.6759, 12.5655, "Europe/Copenhagen", "eu-north-1"},
	{"osl", "Oslo", "Oslo", "Norway", "NO", 59.9127, 10.7461, "Europe/Oslo", "eu-north-1"},
	{"arn", "Stockholm", "Stockholm", "Sweden", "SE", 59.3294, 18.0687, "Europe/Stockholm", "eu-north-1"},
	{"hel", "Helsinki", "Uusimaa", "Finland", "FI", 60.1695, 24.9354, "Europe/Helsinki", "eu-north-1"},
	{"waw", "Warsaw", "Mazovia", "Poland", "PL", 52.2298, 21.0118, "Europe/Warsaw", "eu-central-1"},
	{"prg", "Prague", "Prague", "Czechia", "CZ", 50.0880, 14.4208, "Europe/Prague", "eu-central-1"},
	{"yul", "Montreal", "Quebec", "Canada", "CA", 45.5088, -73.5878, "America/Toronto", "ca-central-1"},
	{"yyz", "Toronto", "Ontario", "Canada", "CA", 43.7001, -79.4163, "America/Toronto", "ca-central-1"},
	{"yyc", "Calgary", "Alberta", "Canada", "CA", 51.0501, -114.0853, "America/Edmonton", "ca-west-1"},
	{"iad", "Ashburn", "Virginia", "United States", "US", 39.0437, -77.4875, "America/New_York", "us-east-1"},
	{"ewr", "Newark", "New Jersey", "United States", "US", 40.7357, -74.1724, "America/New_York", "us-east-1"},
	{"bos", "Boston", "Massachusetts", "United States", "US", 42.3584, -71.0598, "America/New_York", "us-east-1"},
	{"atl", "Atlanta", "Georgia", "United States", "US", 33.7490, -84.3880, "America/New_York", "us-east-1"},
	{"mia", "Miami", "Florida", "United States", "US", 25.7743, -80.1937, "America/New_York", "us-east-1"},
	{"ord", "Chicago", "Illinois", "United States", "US", 41.8500, -87.6500, "America/Chicago", "us-east-2"},
	{"cmh", "Columbus", "Ohio", "United States", "US", 39.9612, -82.9988, "America/New_York", "us-east-2"},
	{"dfw", "Dallas", "Texas", "United States", "US", 32.7831, -96.8067, "America/Chicago", "us-east-2"},
	{"aus", "Austin", "Texas", "United States", "US", 30.2672, -97.7431, "America/Chicago", "us-east-2"},
	{"den", "Denver", "Colorado", "United States", "US", 39.7392, -104.9847, "America/Denver", "us-west-2"},
	{"slc", "Salt Lake City", "Utah", "United States", "US", 40.7608, -111.8911, "America/Denver", "us-west-2"},
	{"phx", "Phoenix", "Arizona", "United States", "US", 33.4484, -112.0740, "America/Phoenix", "us-west-1"},
	{"las", "Las Vegas", "Nevada", "United States", "US", 36.1750, -115.1372, "America/Los_Angeles", "us-west-1"},
	{"lax", "Los Angeles", "California", "United States", "US", 34.0522, -118.2437, "America/Los_Angeles", "us-west-1"},
	{"sjc", "San Jose", "California", "United States", "US", 37.3394, -121.8950, "America/Los_Angeles", "us-west-1"},
	{"pdx", "Portland", "Oregon", "United States", "US", 45.5234, -122.6762, "America/Los_Angeles", "us-west-2"},
	{"sea", "Seattle", "Washington", "United States", "US", 47.6062, -122.3321, "America/Los_Angeles", "us-west-2"},
	{"qro", "Querétaro", "Querétaro", "Mexico", "MX", 20.5881, -100.3881, "America/Mexico_City", "mx-central-1"},
	{"gru", "São Paulo", "São Paulo", "Brazil", "BR", -23.5475, -46.6361, "America/Sao_Paulo", "sa-east-1"},
	{"scl", "Santiago", "Santiago Metropolitan", "Chile", "CL", -33.4569, -70.6483, "America/Santiago", "sa-east-1"},
	{"bog", "Bogotá", "Bogota D.C.", "Colombia", "CO", 4.6097, -74.0818, "America/Bogota", "us-east-1"},
}
