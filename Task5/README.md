## 1) Подготовка namespace

```bash
kubectl create ns traffic-lab
kubectl config set-context --current --namespace=traffic-lab
```

## 2) 4 сервиса (pod + service) на Nginx с метками

```bash
kubectl run front-end-app --image=nginx --labels role=front-end --expose --port 80
kubectl run back-end-api-app --image=nginx --labels role=back-end-api --expose --port 80

kubectl run admin-front-end-app --image=nginx --labels role=admin-front-end --expose --port 80
kubectl run admin-back-end-api-app --image=nginx --labels role=admin-back-end-api --expose --port 80
```

## 3) NetworkPolicy

В файле `non-admin-api-allow.yaml`:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: front-end-allow-only-from-back-end-api
spec:
  podSelector:
    matchLabels:
      role: front-end
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              role: back-end-api
      ports:
        - protocol: TCP
          port: 80

apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: back-end-api-allow-only-from-front-end
spec:
  podSelector:
    matchLabels:
      role: back-end-api
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              role: front-end
      ports:
        - protocol: TCP
          port: 80

apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: admin-front-end-allow-only-from-admin-back-end-api
spec:
  podSelector:
    matchLabels:
      role: admin-front-end
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              role: admin-back-end-api
      ports:
        - protocol: TCP
          port: 80

apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: admin-back-end-api-allow-only-from-admin-front-end
spec:
  podSelector:
    matchLabels:
      role: admin-back-end-api
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              role: admin-front-end
      ports:
        - protocol: TCP
          port: 80
```

Применяем:

```bash
kubectl apply -f non-admin-api-allow.yaml
kubectl get networkpolicy
```

## 4) Проверка

### Разрешено: front-end → back-end-api

```bash
kubectl run fe-test --rm -i -t --image=alpine --labels role=front-end -- sh
...
apk add --no-cache wget
wget -qO- --timeout=2 http://back-end-api-app
```

### Запрещено: front-end → admin-back-end-api

(в том же контейнере)

```sh
wget -qO- --timeout=2 http://admin-back-end-api-app
```


### Разрешено: admin-front-end → admin-back-end-api

```bash
kubectl run afe-test --rm -i -t --image=alpine --labels role=admin-front-end -- sh
apk add --no-cache wget
wget -qO- --timeout=2 http://admin-back-end-api-app
```

### Запрещено

```bash
kubectl run rnd-test --rm -i -t --image=alpine -- sh
apk add --no-cache wget
wget -qO- --timeout=2 http://back-end-api-app
```
