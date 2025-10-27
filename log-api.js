/**
 * Analiza logs de acceso a una API para detectar patrones sospechosos
 * y posibles ataques de fuerza bruta o spam
 *
 * @param {Array<Object>} logs - Array de logs de acceso
 * @param {Object} config - Configuración de detección
 * @returns {Object} Reporte de actividad sospechosa
 *
 * Estructura de log:
 * {
 * ip: "192.168.1.1",
 * endpoint: "/api/login",
 * timestamp: 1697123456789,
 * status: 401,
 * user_agent: "Mozilla/5.0...",
 * response_time: 150
 * }
 *
 * Config ejemplo:
 * {
 * max_requests_per_minute: 60,
 * max_failed_logins: 5,
 * suspicious_endpoints: ["/api/login", "/api/admin"],
 * time_window: 300000 // 5 minutos en ms
 * }
 */
// funcion para detectar actividad sospechosa
function detectarActividadSospechosa(logs, config) {
  // Objeto donde guardaremos los resultados
  const reporte = { // se declara el objeto reporte con los resultados
    ips_sospechosas: [],
    ataques_fuerza_bruta: [],
    endpoints_bajo_ataque: [],
    total_eventos_sospechosos: 0
  };

  // Contadores por IP
  const contadorPorIP = {}; // se declara el contador de requests por IP
  const fallosPorIP = {}; // se declara el contador de fallos por IP

  // Recorremos todos los logs
  for (const log of logs) {
    const ip = log.ip;

    // Si la IP no está en los contadores, la creamos
    if (!contadorPorIP[ip]) contadorPorIP[ip] = 0; // si la IP no está en los contadores, se inicializa en 0
    if (!fallosPorIP[ip]) fallosPorIP[ip] = 0; // si la IP no está en los contadores, se inicializa en 0

    // Aumentar conteo total de requests
    contadorPorIP[ip]++; // se incrementa el contador de requests por IP

    // Si es un login fallido (status 401), aumentamos su contador
    if (log.endpoint === "/api/login" && log.status === 401) {
      fallosPorIP[ip]++; // se incrementa el contador de fallos por IP
    }

    // Revisar si accede a endpoints sensibles
    if (config.suspicious_endpoints.includes(log.endpoint)) {
      if (!reporte.endpoints_bajo_ataque.includes(log.endpoint)) {
        reporte.endpoints_bajo_ataque.push(log.endpoint); // se agrega el endpoint a la lista de endpoints bajo ataque
      }
    }
  }

  // Analizar resultados
  for (const ip in contadorPorIP) {
    if (contadorPorIP[ip] > config.max_requests_per_minute) {
      reporte.ips_sospechosas.push(ip);
      reporte.total_eventos_sospechosos++;
    }
  }
//  bucle para analizar los fallos por IP y detectar ataques de fuerza bruta
  for (const ip in fallosPorIP) {
    if (fallosPorIP[ip] > config.max_failed_logins) { // si el numero de fallos por IP es mayor al maximo de fallos permitidos, se agrega la IP a la lista de ataques de fuerza bruta
      reporte.ataques_fuerza_bruta.push(ip); // se agrega la IP a la lista de ataques de fuerza bruta
      reporte.total_eventos_sospechosos++; // se incrementa el contador de eventos sospechosos
    }
  }

  return reporte;
}

const logs = [
  { ip: "192.168.1.1", endpoint: "/api/login", status: 401 },
  { ip: "192.168.1.1", endpoint: "/api/login", status: 401 },
  { ip: "192.168.1.1", endpoint: "/api/login", status: 401 },
  { ip: "192.168.1.1", endpoint: "/api/login", status: 401 },
  { ip: "192.168.1.1", endpoint: "/api/login", status: 401 },
  { ip: "192.168.1.1", endpoint: "/api/login", status: 401 },
  { ip: "192.168.1.2", endpoint: "/api/admin", status: 200 },
];

const config = {
  max_requests_per_minute: 5,
  max_failed_logins: 5,
  suspicious_endpoints: ["/api/login", "/api/admin"]
};

console.log(detectarActividadSospechosa(logs, config));
