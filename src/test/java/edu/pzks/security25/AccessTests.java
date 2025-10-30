package edu.pzks.security25;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.test.context.support.WithAnonymousUser;
import org.springframework.security.test.context.support.WithMockUser;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import org.springframework.test.web.servlet.MockMvc;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

@SpringBootTest
public class AccessTests {

    @Autowired
    private WebApplicationContext context;

    private MockMvc mockMvc;

    @BeforeEach
    public void setup() {
        mockMvc = MockMvcBuilders
                .webAppContextSetup(context)
                .apply(springSecurity())
                .build();
    }

    // 5 тестiв для анонiмного користувача

    @Test
    @WithAnonymousUser
    void whenAnonymous_thenGetItems_isUnauthorized() throws Exception {
        // Анонімний користувач повинен отримати 401 Unauthorized при спробі отримати всі елементи.
        mockMvc.perform(get("/api/v1/items"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @WithAnonymousUser
    void whenAnonymous_thenGetOneItem_isUnauthorized() throws Exception {
        // Анонімний користувач не може отримати один конкретний елемент.
        mockMvc.perform(get("/api/v1/items/1"))
                .andExpect(status().isUnauthorized());
    }
    
    @Test
    @WithAnonymousUser
    void whenAnonymous_thenPostItem_isUnauthorized() throws Exception {
        // Анонімному користувачу заборонено створювати нові елементи.
        mockMvc.perform(post("/api/v1/items")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"test\",\"description\":\"test\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @WithAnonymousUser
    void whenAnonymous_thenPutItem_isUnauthorized() throws Exception {
        // Анонімному користувачу заборонено оновлювати елементи.
        mockMvc.perform(put("/api/v1/items")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"id\":\"1\",\"name\":\"test\",\"description\":\"test\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @WithAnonymousUser
    void whenAnonymous_thenDeleteItem_isUnauthorized() throws Exception {
        // Анонімному користувачу заборонено видаляти елементи.
        mockMvc.perform(delete("/api/v1/items/1"))
                .andExpect(status().isUnauthorized());
    }


    // 5 тестid для користувача

    @Test
    @WithMockUser(roles = "USER")
    void whenUser_thenGetItems_isOk() throws Exception {
        // Користувач має доступ до перегляду всіх елементів.
        mockMvc.perform(get("/api/v1/items"))
                .andExpect(status().isOk());
    }

    @Test
    @WithMockUser(roles = "USER")
    void whenUser_thenGetHelloAdmin_isForbidden() throws Exception {
        // Користувачу заборонено доступ до ендпоінтів для ADMIN.
        mockMvc.perform(get("/api/v1/items/hello/admin"))
                .andExpect(status().isForbidden());
    }

    @Test
    @WithMockUser(roles = "USER")
    void whenUser_thenPostItem_isForbidden() throws Exception {
        // Користувачу заборонено створювати елементи.
        mockMvc.perform(post("/api/v1/items")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"test\",\"description\":\"test\"}"))
                .andExpect(status().isForbidden());
    }
    
    @Test
    @WithMockUser(roles = "USER")
    void whenUser_thenPutItem_isForbidden() throws Exception {
        // Користувачу заборонено оновлювати елементи.
        mockMvc.perform(put("/api/v1/items")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"id\":\"1\",\"name\":\"test\",\"description\":\"test\"}"))
                .andExpect(status().isForbidden());
    }

    @Test
    @WithMockUser(roles = "USER")
    void whenUser_thenDeleteItem_isForbidden() throws Exception {
        // Користувачу заборонено видаляти елементи.
        mockMvc.perform(delete("/api/v1/items/1"))
                .andExpect(status().isForbidden());
    }

    //Тести для адмiна

    @Test
    @WithMockUser(roles = "ADMIN")
    void whenAdmin_thenGetItems_isOk() throws Exception {
        // Адмін може переглядати всі елементи.
        mockMvc.perform(get("/api/v1/items"))
                .andExpect(status().isOk());
    }

    @Test
    @WithMockUser(roles = "ADMIN")
    void whenAdmin_thenGetHelloAdmin_isOk() throws Exception {
        // Адмін має доступ до своїх спеціальних ендпоінтів.
        mockMvc.perform(get("/api/v1/items/hello/admin"))
                .andExpect(status().isOk());
    }
    
    @Test
    @WithMockUser(roles = "ADMIN")
    void whenAdmin_thenPostItem_isOk() throws Exception {
        // Адмін може створювати нові елементи.
        mockMvc.perform(post("/api/v1/items")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"test\",\"description\":\"test\"}"))
                .andExpect(status().isOk());
    }
    
    @Test
    @WithMockUser(roles = "ADMIN")
    void whenAdmin_thenPutItem_isOk() throws Exception {
        // Адмін може оновлювати існуючі елементи.
        mockMvc.perform(put("/api/v1/items")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"id\":\"1\",\"name\":\"test\",\"description\":\"test\"}"))
                .andExpect(status().isOk());
    }

    @Test
    @WithMockUser(roles = "ADMIN")
    void whenAdmin_thenDeleteItem_isForbidden() throws Exception {
        // Адміну заборонено видаляти елементи
        mockMvc.perform(delete("/api/v1/items/1"))
                .andExpect(status().isForbidden());
    }

    //Тести для суперадмiна

    @Test
    @WithMockUser(roles = "SUPERADMIN")
    void whenSuperAdmin_thenGetItems_isOk() throws Exception {
        // Суперадмін може переглядати всі елементи.
        mockMvc.perform(get("/api/v1/items"))
                .andExpect(status().isOk());
    }

    @Test
    @WithMockUser(roles = "SUPERADMIN")
    void whenSuperAdmin_thenGetHelloAdmin_isForbidden() throws Exception {
        // Суперадміну заборонено доступ до ендпоінту з точною перевіркою ADMIN
        mockMvc.perform(get("/api/v1/items/hello/admin"))
                .andExpect(status().isForbidden());
    }
    
    @Test
    @WithMockUser(roles = "SUPERADMIN")
    void whenSuperAdmin_thenPostItem_isOk() throws Exception {
        // Суперадмін може створювати елементи.
        mockMvc.perform(post("/api/v1/items")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"test\",\"description\":\"test\"}"))
                .andExpect(status().isOk());
    }

    @Test
    @WithMockUser(roles = "SUPERADMIN")
    void whenSuperAdmin_thenPutItem_isOk() throws Exception {
        // Суперадмін може оновлювати елементи.
        mockMvc.perform(put("/api/v1/items")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"id\":\"1\",\"name\":\"test\",\"description\":\"test\"}"))
                .andExpect(status().isOk());
    }

    @Test
    @WithMockUser(roles = "SUPERADMIN")
    void whenSuperAdmin_thenDeleteItem_isOk() throws Exception {
        // Суперадмін може видаляти елементи.
        mockMvc.perform(delete("/api/v1/items/1"))
                .andExpect(status().isOk());
    }
}