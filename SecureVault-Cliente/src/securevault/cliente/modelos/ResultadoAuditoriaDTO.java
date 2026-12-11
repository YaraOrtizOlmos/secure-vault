package securevault.cliente.modelos;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/** Resultado global e individual por idOrden, obtenido en una misma ejecución. */
public final class ResultadoAuditoriaDTO {
    private final boolean integridadVerificada;
    private final Map<Integer, String> resultados;

    public ResultadoAuditoriaDTO(boolean integridadVerificada, Map<Integer, String> resultados) {
        this.integridadVerificada = integridadVerificada;
        this.resultados = Collections.unmodifiableMap(new LinkedHashMap<>(resultados));
    }

    public boolean isIntegridadVerificada() {
        return integridadVerificada;
    }

    public Map<Integer, String> getResultados() {
        return resultados;
    }
}
