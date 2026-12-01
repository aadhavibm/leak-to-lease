package org.springframework.samples.petclinic.api.application;

import java.net.ConnectException;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicBoolean;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.http.HttpStatus;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.server.ResponseStatusException;
import reactor.core.publisher.Mono;
import reactor.core.publisher.Flux;
import reactor.test.StepVerifier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CustomersServiceClientTest {

    @Test
    void returnsOwnerWithoutCallingADownstreamService() {
        CustomersServiceClient client = client(Mono.just(ClientResponse.create(HttpStatus.OK)
            .header("Content-Type", "application/json")
            .body("""
                {"id":1,"firstName":"George","pets":[]}
                """).build()));

        var owner = client.getOwner(1).block();
        assertThat(owner.firstName()).isEqualTo("George");
        assertThat(owner.visitsUnavailable()).isFalse();
    }

    @ParameterizedTest
    @ValueSource(ints = {400, 429})
    void preservesCustomerClientErrorStatus(int status) {
        CustomersServiceClient client = client(Mono.just(ClientResponse.create(HttpStatus.valueOf(status)).build()));

        assertThatThrownBy(() -> client.getOwner(1).block())
            .isInstanceOfSatisfying(ResponseStatusException.class,
                error -> assertThat(error.getStatusCode().value()).isEqualTo(status));
    }

    @Test
    void missingOwnerRemainsNotFoundRatherThanServiceUnavailable() {
        CustomersServiceClient client = client(Mono.just(ClientResponse.create(HttpStatus.NOT_FOUND).build()));

        assertThatThrownBy(() -> client.getOwner(99).block())
            .isInstanceOfSatisfying(ResponseStatusException.class, error -> {
                assertThat(error.getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);
                assertThat(error.getReason()).isEqualTo("Owner 99 not found");
            });
    }

    @ParameterizedTest
    @ValueSource(ints = {500, 503})
    void translatesCustomerServerErrorsToServiceUnavailable(int status) {
        CustomersServiceClient client = client(Mono.just(ClientResponse.create(HttpStatus.valueOf(status)).build()));

        assertServiceUnavailable(client);
    }

    @Test
    void translatesConnectionErrorsToServiceUnavailable() {
        assertServiceUnavailable(client(Mono.error(new ConnectException("Simulated connection failure"))));
    }

    @Test
    void rejectsEmptySuccessResponse() {
        assertServiceUnavailable(client(Mono.just(ClientResponse.create(HttpStatus.OK).build())));
    }

    @Test
    void rejectsInvalidSuccessResponse() {
        assertServiceUnavailable(client(Mono.just(ClientResponse.create(HttpStatus.OK)
            .header("Content-Type", "application/json").body("not JSON").build())));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void stalledResponseOrBodyTimesOutAndCancelsTheRequest(boolean stallsInBody) {
        AtomicBoolean cancelled = new AtomicBoolean();
        CustomersServiceClient client = client(stallsInBody
            ? Mono.just(ClientResponse.create(HttpStatus.OK).header("Content-Type", "application/json")
                .body(Flux.<DataBuffer>never().doOnCancel(() -> cancelled.set(true))).build())
            : Mono.<ClientResponse>never().doOnCancel(() -> cancelled.set(true)));

        StepVerifier.withVirtualTime(() -> client.getOwner(1))
            .expectSubscription()
            .expectNoEvent(Duration.ofSeconds(9))
            .thenAwait(Duration.ofSeconds(1))
            .expectErrorSatisfies(error -> assertThat(error)
                .isInstanceOfSatisfying(ResponseStatusException.class,
                    response -> assertThat(response.getStatusCode()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE)))
            .verify(Duration.ofSeconds(1));
        assertThat(cancelled).isTrue();
    }

    private CustomersServiceClient client(Mono<ClientResponse> response) {
        return new CustomersServiceClient(WebClient.builder().exchangeFunction(request -> response));
    }

    private void assertServiceUnavailable(CustomersServiceClient client) {
        assertThatThrownBy(() -> client.getOwner(1).block())
            .isInstanceOfSatisfying(ResponseStatusException.class,
                error -> assertThat(error.getStatusCode()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE));
    }
}
